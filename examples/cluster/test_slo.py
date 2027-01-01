#!/usr/bin/env python3
"""Container-level SLO evaluation for the cluster example.

Five strata x five runs x five samples through the public HTTP facade,
every sample bounded by the 10-second decision deadline. Every attempted
sample is recorded with its raw wall-clock start/end; nothing is
excluded, replaced, or reclassified after start.

Strata
------
1. admission         - merge round-trip (idempotent re-admission through
                       the bootstrap credential generation)
2. direct-packet     - data-plane probe to a session peer, admission-ack
                       bounded
3. routed-packet     - label-selected send through the registered
                       first-match load balancer; multi-hop relay inside
                       the hop budget when the pair is not adjacent
4. node-metadata     - descriptor revision and label seen by all peers
5. resource-metadata - resource version and labels seen by all peers

The setup phases (readiness, merge, topology shaping, label convergence,
warm-up) are untimed. Audit path evidence: with SLO=1 ./up.sh the
containers build with the library's audit feature and up.sh tails each
container into .run/logs/n<i>.log; this harness asserts the semantic
path events (descriptor installed, resource pass settled, dial started)
appear during the suite, not that any event proves a particular sample.

Run: SLO=1 ./up.sh && python3 test_slo.py && ./down.sh
"""

import json
import re
import secrets
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPException
from pathlib import Path

N = 9
BASE_PORT = 18080  # instance i serves http://127.0.0.1:{BASE_PORT + i}
DEADLINE_MS = 10_000
RUNS = 5
SAMPLES_PER_STRATUM = 5
STRATA = [
    "admission",
    "direct-packet",
    "routed-packet",
    "node-metadata",
    "resource-metadata",
]
LOG_DIR = Path(__file__).parent / ".run" / "logs"
REPORT = Path(__file__).with_name("slo-report.json")
SLO_LABEL = "example.org/labels/slo"
AUDIT_EVENTS = ("member descriptor installed", "resource pass settled", "member dial started")

# Fixed senders keep every stratum's sample path deterministic.
ADMISSION_NODE = 3
DIRECT_NODE = 4
ROUTED_NODE = 2
ROUTED_TARGET = 9
METADATA_NODE = 5
RESOURCE_NODE = 6


def http(method: str, node: int, path: str, body: dict | None = None, timeout: float = 12.0):
    url = f"http://127.0.0.1:{BASE_PORT + node}{path}"
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(url, data=data, method=method)
    if data:
        request.add_header("content-type", "application/json")
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.loads(response.read())


def try_http(method: str, node: int, path: str, body: dict | None = None, timeout: float = 5.0):
    try:
        return http(method, node, path, body, timeout)
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError):
        return None


def percentile(samples: list[float], p: float) -> float:
    ordered = sorted(samples)
    index = max(0, min(len(ordered) - 1, int(len(ordered) * p)))
    return ordered[index]


def node_id(node: int) -> str:
    return http("GET", node, "/status")["node_id"]


def wait_ready(deadline_s: float = 120) -> None:
    started = time.monotonic()
    pending = set(range(1, N + 1))
    while pending:
        for node in sorted(pending):
            if try_http("GET", node, "/status") is not None:
                pending.discard(node)
        if pending and time.monotonic() - started > deadline_s:
            raise SystemExit(f"instances never became ready: {sorted(pending)}")
        if pending:
            time.sleep(0.5)
    print(f"[ready] all {N} instances answer /status ({time.monotonic() - started:.1f}s)")


def merge_phase() -> None:
    print(f"[merge] merging n2..n{N} through n1, concurrently")

    def merge(node: int) -> None:
        deadline = time.monotonic() + 120
        while True:
            result = try_http("POST", node, "/merge", {
                "bootstrap_http": "n1:8080",
                "bootstrap_wss": "wss://n1:9443",
            }, timeout=45)
            if result is not None and result.get("merged"):
                print(f"[merge] n{node} merged")
                return
            if time.monotonic() > deadline:
                raise SystemExit(f"n{node} never merged")
            time.sleep(1)

    with ThreadPoolExecutor(max_workers=N - 1) as pool:
        list(pool.map(merge, range(2, N + 1)))


def wait_members(expected: int, deadline_s: float = 120) -> None:
    started = time.monotonic()
    while True:
        statuses = {n: try_http("GET", n, "/status", timeout=2) for n in range(1, N + 1)}
        ok = [n for n, s in statuses.items() if s is not None and s.get("members") == expected]
        if len(ok) == N:
            print(f"[membership] every node observes {expected} members "
                  f"({time.monotonic() - started:.1f}s)")
            return
        if time.monotonic() - started > deadline_s:
            raise SystemExit(f"membership never converged to {expected}")
        time.sleep(0.5)


def shape_topology() -> dict[int, str]:
    """Add ring edges over the merge star; admission does not reveal the route."""
    ids = {node: node_id(node) for node in range(1, N + 1)}
    if len(set(ids.values())) != N or not all(isinstance(i, str) and i for i in ids.values()):
        raise SystemExit("expected distinct node IDs on all cluster ports")
    for node in range(2, N):
        peer = node + 1
        result = try_http("POST", node, "/connect", {
            "endpoint": f"wss://n{peer}:9443",
            "node_id": ids[peer],
        }, timeout=30)
        print(f"[topology] n{node} -> n{peer}: "
              f"{'connected' if result is not None else 'failed (may already exist)'}")
    time.sleep(1)
    return ids


def label_target_and_wait(sender: int, target: int, deadline_s: float = 90) -> None:
    """Labels the routed target and waits (untimed) until the sender's
    descriptor store resolves the selector, proven by one warm-up send."""
    result = http("POST", target, "/metadata", {"labels": {
        "example.org/labels/zone": "edge",
    }})
    print(f"[label] n{target} metadata at revision {result['revision']}")
    started = time.monotonic()
    while True:
        probe = try_http("POST", sender, "/packets/routed", {
            "selector": "example.org/labels/zone=edge",
        }, timeout=30)
        if probe is not None and probe.get("destination") == node_id(target):
            print(f"[warm-up] routed send n{sender} -> n{target} resolved "
                  f"({time.monotonic() - started:.1f}s)")
            return
        if time.monotonic() - started > deadline_s:
            raise SystemExit("the selector never converged on the sender")
        time.sleep(1)


def valid_version(version: dict, writer: str) -> bool:
    return (isinstance(version, dict) and version.get("writer") == writer
            and type(version.get("timestamp_millis")) is int and version["timestamp_millis"] > 0
            and version.get("removal") is False
            and isinstance(version.get("digest"), str)
            and re.fullmatch("[0-9a-f]{64}", version["digest"]) is not None)


def metadata_sample(record: dict, ids: dict[int, str], started: int) -> None:
    """One write, then poll only outstanding observers within the same budget."""
    deadline = started + DEADLINE_MS * 1_000_000

    def remaining() -> float:
        seconds = (deadline - time.monotonic_ns()) / 1e9
        if seconds <= 0:
            raise TimeoutError("metadata convergence deadline")
        return seconds

    descriptor = record["stratum"] == "node-metadata"
    owner = METADATA_NODE if descriptor else RESOURCE_NODE
    writer = ids[owner]
    marker = secrets.token_hex(12)
    pending = [node for node in ids if node != owner]
    observations = {}
    record.update(writer=writer, pending=pending, observations=observations)
    if descriptor:
        labels = {SLO_LABEL: marker}
        record["labels"] = labels
        write = http("POST", owner, "/metadata", {"labels": labels}, timeout=remaining())
        record["write"] = write
        revision = write["revision"]
        if type(revision) is not int or revision <= 0:
            raise ValueError("invalid owner revision")
    else:
        name = f"radiata.woooo.tech/resources/slo-{record['run']}-{record['index']}"
        path = f"/resources/{name}"
        body = {"type": "slo", "uri": f"demo.org/slo/{marker}"}
        expected = {"name": name, "labels": {**body, "custom": {}}}
        record["expected"] = expected
        write = http("PUT", owner, path, body, timeout=remaining())
        record["write"] = write
        if (write["accepted"] is not True or write["is_winner"] is not True
                or not valid_version(write["version"], writer)):
            raise ValueError("expected a winning live version from the writer")
        expected["version"] = write["version"]

    while pending:
        for node in pending.copy():
            if descriptor:
                status = http("GET", node, "/status", timeout=remaining())
                if status["node_id"] != ids[node]:
                    raise ValueError(f"unexpected observer identity on n{node}")
                view = status["member_metadata"].get(writer)
                member_status = status["member_statuses"].get(writer)
                matched = (member_status in ("reachable", "unreachable") and view is not None
                           and type(view["revision"]) is int and view["revision"] == revision
                           and view["labels"].get(SLO_LABEL) == marker)
            else:
                try:
                    view = http("GET", node, path, timeout=remaining())
                except urllib.error.HTTPError as error:
                    error.close()
                    if error.code != 404:
                        raise
                    view = None
                matched = (view == expected and valid_version(view["version"], writer))
            elapsed = (time.monotonic_ns() - started) / 1e6
            observations[node] = {"elapsed_ms": elapsed, "view": view}
            if descriptor:
                observations[node]["member_status"] = member_status
            if matched and elapsed <= DEADLINE_MS:
                pending.remove(node)
        if pending:
            time.sleep(min(0.1, remaining()))
    record["slowest_observation_ms"] = max(o["elapsed_ms"] for o in observations.values())


def sample(record: dict, ids: dict[int, str]) -> None:
    """Keep wall-clock timestamps, but decide on the unrounded monotonic interval."""
    record["started_at_ms"] = time.time_ns() // 1_000_000
    started = time.monotonic_ns()
    stratum = record["stratum"]
    outcome = "ok"
    try:
        if stratum == "admission":
            result = http("POST", ADMISSION_NODE, "/merge", {
                "bootstrap_http": "n1:8080",
                "bootstrap_wss": "wss://n1:9443",
            }, timeout=DEADLINE_MS / 1000)
            record["response"] = result
            if result["merged"] is not True or result["peer"] != ids[1]:
                raise ValueError("expected merge through n1")
        elif stratum in ("direct-packet", "routed-packet"):
            if stratum == "direct-packet":
                result = http("POST", DIRECT_NODE, "/stream-probe", timeout=DEADLINE_MS / 1000)
            else:
                result = http("POST", ROUTED_NODE, "/packets/routed", {
                    "selector": "example.org/labels/zone=edge",
                }, timeout=DEADLINE_MS / 1000)
            record["response"] = result
            ack = result["admission_ack_us"]
            if type(ack) is not int or not 0 <= ack <= DEADLINE_MS * 1000:
                raise ValueError("invalid or late admission ACK")
            if stratum == "routed-packet" and result["destination"] != ids[ROUTED_TARGET]:
                raise ValueError("unexpected routed destination")
        else:
            metadata_sample(record, ids, started)
    except (OSError, HTTPException, KeyError, TypeError, ValueError, AttributeError) as error:
        outcome = f"error: {error}"
    elapsed_ns = time.monotonic_ns() - started
    record["ended_at_ms"] = time.time_ns() // 1_000_000
    record["elapsed_ms"] = elapsed_ns / 1e6
    if outcome == "ok" and elapsed_ns > DEADLINE_MS * 1_000_000:
        outcome = "over-deadline"
    record["outcome"] = outcome


def run_samples(ids: dict[int, str]) -> list[dict]:
    samples: list[dict] = []
    for run in range(1, RUNS + 1):
        for stratum in STRATA:
            for index in range(1, SAMPLES_PER_STRATUM + 1):
                if stratum == "admission":
                    # The documented admission contract rate-limits merges
                    # (RATE_PER_SOURCE = 16 per 60s fixed window at the
                    # receiver); the harness paces its samples inside
                    # that budget.
                    time.sleep(8)
                record = {"run": run, "index": index, "stratum": stratum}
                sample(record, ids)
                samples.append(record)
                mark = "ok" if record["outcome"] == "ok" else f"FAILED ({record['outcome']})"
                print(f"[sample] run {run} {stratum:<18} #{index}: "
                      f"{record['elapsed_ms']:>9.3f} ms  {mark}")
    return samples


def write_report(samples: list[dict], ids: dict[int, str], audit: dict) -> bool:
    per_stratum = {}
    for stratum in STRATA:
        stratum_samples = [s for s in samples if s["stratum"] == stratum]
        ok_latencies = [s["elapsed_ms"] for s in stratum_samples if s["outcome"] == "ok"]
        per_stratum[stratum] = {
            "samples": len(stratum_samples),
            "ok": len(ok_latencies),
            "p50_ms": percentile(ok_latencies, 0.50) if ok_latencies else None,
            "p95_ms": percentile(ok_latencies, 0.95) if ok_latencies else None,
            "max_ms": max(ok_latencies) if ok_latencies else None,
        }
    expected = [(run, stratum, index) for run in range(1, RUNS + 1) for stratum in STRATA
                for index in range(1, SAMPLES_PER_STRATUM + 1)]
    actual = [(s["run"], s["stratum"], s["index"]) for s in samples]
    passed = (actual == expected and audit["ok"] and len(ids) == N
              and all(s["outcome"] == "ok" for s in samples))
    report = {
        "schema": "radiata.woooo.tech/schemas/v1/slo-report",
        "profile": {
            "members": N,
            "deadline_ms": DEADLINE_MS,
            "runs": RUNS,
            "strata": STRATA,
            "samples_per_stratum_per_run": SAMPLES_PER_STRATUM,
        },
        "node_ids": ids,
        "audit": audit,
        "summary": per_stratum,
        "result": "pass" if passed else "fail",
        "samples": samples,
    }
    REPORT.write_text(json.dumps(report, indent=2) + "\n")
    print(f"[report] {len(samples)} samples written to {REPORT.name}: "
          f"{'PASS' if passed else 'FAIL'}")
    return passed


def audit_paths(offsets: dict[Path, int]) -> dict:
    """Only count audit-target events appended since before setup."""
    events = {event: [] for event in AUDIT_EVENTS}
    errors = []
    for path, offset in offsets.items():
        try:
            with path.open("rb") as log:
                if log.seek(0, 2) <= offset:
                    errors.append(f"no new log data: {path.name}")
                    continue
                log.seek(offset)
                for raw in log:
                    line = re.sub(r"\x1b\[[0-9;]*m", "", raw.decode(errors="replace"))
                    if "audit:" not in line:
                        continue
                    for event in AUDIT_EVENTS:
                        if (path.name not in events[event]
                                and re.search(rf"(?:^|\s)audit:\s+{event}(?:\s|$)", line)):
                            events[event].append(path.name)
        except OSError as error:
            errors.append(str(error))
    missing = [event for event in events if not events[event]]
    return {"ok": not errors and not missing, "events": events, "missing": missing, "errors": errors}


def main() -> None:
    REPORT.unlink(missing_ok=True)  # A setup failure must not leave a previous PASS in place.
    paths = [LOG_DIR / f"n{node}.log" for node in range(1, N + 1)]
    offsets = {path: path.stat().st_size if path.is_file() else 0 for path in paths}
    wait_ready()
    merge_phase()
    wait_members(N)
    ids = shape_topology()
    label_target_and_wait(ROUTED_NODE, ROUTED_TARGET)
    samples = run_samples(ids)
    audit = audit_paths(offsets)
    passed = write_report(samples, ids, audit)
    if not audit["ok"]:
        raise SystemExit(f"SLO FAILED: audit path evidence missing; use SLO=1 ./up.sh: {audit}")
    if not passed:
        failed = [s for s in samples if s["outcome"] != "ok"]
        raise SystemExit(f"SLO FAILED: {len(failed)} sample(s) outside the "
                         f"{DEADLINE_MS} ms deadline or erroring")
    print(f"SLO PASS: {len(samples)}/{len(samples)} samples inside {DEADLINE_MS} ms")


if __name__ == "__main__":
    sys.exit(main())
