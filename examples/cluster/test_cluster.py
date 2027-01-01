#!/usr/bin/env python3
"""Exercises the 9-instance radiata demo cluster from the outside.

Phases
------
1. readiness      - every instance's /status answers
2. merge          - n2..n9 merge through the n1 bootstrap; every node
                    must observe 9 members
3. topology       - shape the sparse graph (ring + chords, degree 4) and
                    verify every node reports 4 sessions
4. correctness    - writes converge to a digest-identical value on all
                    nine nodes
5. latency        - convergence time distribution over many writes, plus
                    local read latency and probe admission latency
6. fault recovery - graceful stop and SIGKILL crash of instances; the
                    survivors must keep accepting and converging writes,
                    and the restarted instance must catch back up
7. availability   - writes keep succeeding while instances are down

Run: python3 test_cluster.py   (after FIXED_TOPOLOGY=1 ./up.sh)
"""

import json
import os
import random
import statistics
import subprocess
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from link_fault import relay

N = 9
# n1's ring/chord neighbors (2, 4, 7, 9) merge directly and stay connected.
RELAY_NODES = {3, 5, 6, 8}
BASE_PORT = 18080  # instance i serves http://127.0.0.1:{BASE_PORT + i}


def http(method: str, node: int, path: str, body: dict | None = None, timeout: float = 10.0):
    url = f"http://127.0.0.1:{BASE_PORT + node}{path}"
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(url, data=data, method=method)
    if data:
        request.add_header("content-type", "application/json")
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.loads(response.read())


def try_http(method: str, node: int, path: str, body: dict | None = None, timeout: float = 3.0):
    try:
        return http(method, node, path, body, timeout)
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError):
        return None


def percentile(samples: list[float], p: float) -> float:
    ordered = sorted(samples)
    index = max(0, min(len(ordered) - 1, int(len(ordered) * p)))
    return ordered[index]


def podman(*args: str):
    subprocess.run(["podman", *args], check=True, capture_output=True)


def podman_state(node: int) -> str:
    result = subprocess.run(
        ["podman", "inspect", "-f", "{{.State.Status}}", f"n{node}"],
        capture_output=True, text=True, check=True,
    )
    return result.stdout.strip()


def wait_ready(deadline_s: float = 120) -> None:
    started = time.monotonic()
    pending = set(range(1, N + 1))
    while pending:
        for node in sorted(pending):
            status = try_http("GET", node, "/status")
            if status is not None:
                pending.discard(node)
        if pending and time.monotonic() - started > deadline_s:
            raise SystemExit(f"instances never became ready: {sorted(pending)}")
        if pending:
            time.sleep(0.5)
    print(f"[ready] all {N} instances answer /status ({time.monotonic() - started:.1f}s)")


def node_id(node: int) -> str:
    return http("GET", node, "/status")["node_id"]


def merge_phase(bootstrap: str) -> None:
    """Merges n2..n9 CONCURRENTLY: issuing a credential is non-rotating
    and one live generation admits every subject, so the merges race
    through the same bootstrap without serializing."""
    print("[merge] merging n2..n9 through n1, concurrently")

    def merge(node: int) -> None:
        deadline = time.monotonic() + 120
        while True:
            result = try_http("POST", node, "/merge", {
                "bootstrap_http": "n1:8080",
                "bootstrap_wss": bootstrap if node in RELAY_NODES else "wss://n1:9443",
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
        counts = {node: try_http("GET", node, "/status", timeout=2) for node in range(1, N + 1)}
        ok = [
            node for node, status in counts.items()
            if status is not None and status.get("members") == expected
        ]
        if len(ok) == N:
            print(f"[membership] every node observes {expected} members ({time.monotonic() - started:.1f}s)")
            return
        if time.monotonic() - started > deadline_s:
            raise SystemExit(f"membership never converged to {expected}: {counts}")
        time.sleep(0.5)


def shape_topology(ids: dict[int, str]) -> dict[int, set[str]]:
    neighbors = {node: set() for node in ids}
    edges = []
    for node in range(1, N + 1):
        successor = node % N + 1        # ring edge
        chord = (node + 2) % N + 1      # chord edge, skips two nodes
        edges.append((node, successor))
        edges.append((node, chord))
    for node, peer in edges:
        http("POST", node, "/connect", {
            "endpoint": f"wss://n{peer}:9443",
            "node_id": ids[peer],
        })
        neighbors[node].add(ids[peer])
        neighbors[peer].add(ids[node])
    print(f"[topology] ring+chords dialed: {len(edges)} directed dials")
    return neighbors


def wait_topology(ids: dict[int, str], neighbors: dict[int, set[str]], bootstrap: str | None = None) -> None:
    expected = {node: peers.copy() for node, peers in neighbors.items()}
    if bootstrap is not None:
        for node in RELAY_NODES:
            expected[1].add(ids[node])
            expected[node].add(ids[1])
    deadline = time.monotonic() + 45
    while True:
        statuses = {node: http("GET", node, "/status") for node in ids}
        links = {node: status["links"] for node, status in statuses.items()}
        if all(set(links[node]) == peers and statuses[node]["sessions"] == len(peers)
               for node, peers in expected.items()):
            if bootstrap is not None:
                for node in RELAY_NODES:
                    link = links[node][ids[1]]
                    if link["endpoint"] != bootstrap or not link["id"] or not links[1][ids[node]]["id"]:
                        raise SystemExit(f"n{node} did not merge with n1 through {bootstrap}: {link}")
                print("[topology] verified ring+chords and all four relayed bootstrap links")
            else:
                print("[topology] verified exact ring+chord neighbors after relay shutdown")
            return
        if time.monotonic() > deadline:
            raise SystemExit(f"topology did not converge: expected={expected}, links={links}")
        time.sleep(0.2)


def put_and_converge(writer: int, name: str, value: str) -> tuple[float, str, list[int]]:
    """One write, then poll every node until it reports the same digest.

    Returns (convergence seconds, digest, nodes that lagged at first
    poll). Single-instance failures are tolerated by design: the writer
    polls only instances whose container is running.
    """
    started = time.monotonic()
    response = http("PUT", writer, f"/resources/{name}", {
        "type": "demo",
        "uri": f"radiata://demo/{name}",
        "labels": {"demo.org/labels/value": value, "demo.org/labels/round": name},
    })
    digest = response["version"]["digest"]
    deadline = time.monotonic() + 30
    lagging = list(range(1, N + 1))
    while lagging:
        lagging = []
        for node in range(1, N + 1):
            if podman_state(node) != "running":
                continue
            view = try_http("GET", node, f"/resources/{name}", timeout=2)
            if view is None or view["version"]["digest"] != digest:
                lagging.append(node)
        if not lagging:
            break
        if time.monotonic() > deadline:
            raise SystemExit(f"{name} never converged; lagging: {lagging}")
        time.sleep(0.05)
    return time.monotonic() - started, digest, lagging


def phase_same_writer_rapid_writes() -> None:
    """One writer fires three puts at the same key back to back, inside
    one wall-clock millisecond usually. The LWW register's stamp issue
    must be strictly monotonic per writer (folded-back issue clock), so
    the LAST write wins on every node and the first two never resurface."""
    print("[correctness] rapid same-writer triple write must land the last value")
    name = "demo.org/resources/rapid-triple"
    digests = [
        http("PUT", 2, f"/resources/{name}", {
            "type": "demo",
            "uri": f"radiata://demo/{name}",
            "labels": {"demo.org/labels/value": f"rapid-{index}"},
        })["version"]["digest"]
        for index in range(3)
    ]
    assert len(set(digests)) == 3, "three distinct writes must yield three distinct digests"
    deadline = time.monotonic() + 30
    while True:
        lagging = [
            node for node in range(1, N + 1)
            if podman_state(node) == "running"
            and (try_http("GET", node, f"/resources/{name}", timeout=2) or {}).get(
                "version", {}
            ).get("digest") != digests[-1]
        ]
        if not lagging:
            break
        if time.monotonic() > deadline:
            raise SystemExit(f"rapid triple write never settled on the last value; lagging: {lagging}")
        time.sleep(0.05)
    print(f"[correctness] rapid triple write landed the last value on all nodes")


def phase_correctness_and_latency() -> dict:
    print("[correctness] 30 writes from random writers; every node must match")
    convergence: list[float] = []
    digests = {}
    for round_index in range(30):
        writer = random.randint(1, N)
        name = f"demo.org/resources/kv-{round_index:03d}"
        seconds, digest, _ = put_and_converge(writer, name, f"value-{round_index}")
        convergence.append(seconds)
        digests[name] = digest
    local_reads: list[float] = []
    for _ in range(200):
        started = time.monotonic()
        http("GET", 1, "/resources/demo.org/resources/kv-000", timeout=2)
        local_reads.append((time.monotonic() - started) * 1000)
    probes = [try_http("POST", random.randint(1, N), "/stream-probe", timeout=5) for _ in range(30)]
    probe_times = [entry["admission_ack_us"] / 1000 for entry in probes if entry]
    report = {
        "writes": len(convergence),
        "converge_p50_ms": percentile(convergence, 0.5) * 1000,
        "converge_p90_ms": percentile(convergence, 0.9) * 1000,
        "converge_p99_ms": percentile(convergence, 0.99) * 1000,
        "converge_max_ms": max(convergence) * 1000,
        "local_get_p50_ms": percentile(local_reads, 0.5),
        "probe_admission_p50_ms": percentile(probe_times, 0.5) if probe_times else None,
        "probe_admissions": len(probe_times),
    }
    print(
        f"[latency] converge p50 {report['converge_p50_ms']:.0f} ms | "
        f"p90 {report['converge_p90_ms']:.0f} ms | p99 {report['converge_p99_ms']:.0f} ms | "
        f"max {report['converge_max_ms']:.0f} ms (n={len(convergence)})"
    )
    admission_p50 = f"{report['probe_admission_p50_ms']:.1f} ms" if probe_times else "n/a"
    print(f"[latency] local get p50 {report['local_get_p50_ms']:.1f} ms | "
          f"probe admission p50 {admission_p50} ({report['probe_admissions']}/30 admitted)")
    return report


def merge_again(method: str, node: int) -> None:
    """A restarted instance has no sessions; the operator re-enlists it
    through the bootstrap (POST /merge)."""
    deadline = time.monotonic() + 120
    while True:
        result = try_http("POST", node, "/merge", {
            "bootstrap_http": "n1:8080",
            "bootstrap_wss": "wss://n1:9443",
        }, timeout=45)
        if result is not None and result.get("merged"):
            print(f"[merge] n{node} merged again ({method})")
            return
        if time.monotonic() > deadline:
            raise SystemExit(f"n{node} never re-merged ({method})")
        time.sleep(1)


def phase_fault_recovery(report: dict) -> None:
    # Graceful stop of one mid-graph instance.
    print("[fault] podman stop n5 (graceful)")
    stop_started = time.monotonic()
    podman("stop", "-t", "5", "n5")
    alive = [node for node in range(1, N + 1) if node != 5 and podman_state(node) == "running"]
    seconds, digest, _ = put_and_converge(7, "demo.org/resources/fault-1", "during-stop")
    stop_window = time.monotonic() - stop_started
    assert all(
        (try_http("GET", node, "/resources/demo.org/resources/fault-1", timeout=2) or {})
        .get("version", {}).get("digest") == digest
        for node in alive
    ), "survivors did not converge while n5 was down"
    print(f"[availability] write during n5 outage converged on {len(alive)} survivors in {seconds:.2f}s")

    print("[fault] podman start n5 (restart, same volume)")
    restart_started = time.monotonic()
    podman("start", "n5")
    merge_again("start", 5)
    deadline = time.monotonic() + 90
    while True:
        view = try_http("GET", 5, "/resources/demo.org/resources/fault-1", timeout=2)
        if view is not None and view["version"]["digest"] == digest:
            recovery = time.monotonic() - restart_started
            break
        if time.monotonic() > deadline:
            raise SystemExit("n5 never caught back up after restart")
        time.sleep(0.5)
    print(f"[recovery] n5 caught back up {recovery:.1f}s after restart began")
    wait_members(N, deadline_s=90)

    # Hard crash of another instance.
    print("[fault] podman kill n2 (SIGKILL crash)")
    crash_started = time.monotonic()
    podman("kill", "n2")
    _, crash_digest, _ = put_and_converge(4, "demo.org/resources/fault-2", "after-crash")
    podman("start", "n2")
    merge_again("start", 2)
    deadline = time.monotonic() + 90
    while True:
        view = try_http("GET", 2, "/resources/demo.org/resources/fault-2", timeout=2)
        if view is not None and view["version"]["digest"] == crash_digest:
            break
        if time.monotonic() > deadline:
            raise SystemExit("n2 never caught back up after crash restart")
        time.sleep(0.5)
    report["crash_recovery_s"] = time.monotonic() - crash_started
    print(f"[recovery] n2 crash -> restart -> caught up in {report['crash_recovery_s']:.1f}s total")
    wait_members(N, deadline_s=90)


def phase_observability(report: dict) -> None:
    statuses = {node: http("GET", node, "/status") for node in range(1, N + 1)}
    report["observability"] = {
        str(node): {
            "members": status.get("members"),
            "sessions": status.get("sessions"),
            "store_available": status.get("store_available"),
        }
        for node, status in statuses.items()
    }
    stores = all(entry["store_available"] == 1 for entry in report["observability"].values())
    print(f"[observability] store available on all nodes: {stores}")


def main() -> None:
    random.seed(20260910)
    wait_ready()
    with relay("n1", network=os.environ.get("NETWORK", "radiata-cluster"), engine="podman") as bootstrap:
        merge_phase(bootstrap)
        wait_members(N)
        ids = {node: node_id(node) for node in range(1, N + 1)}
        neighbors = shape_topology(ids)
        wait_topology(ids, neighbors, bootstrap)
    wait_topology(ids, neighbors)

    print("[correctness] verifying the shaped graph stays converged")
    put_and_converge(3, "demo.org/resources/bootstrap-check", "post-topology")
    phase_same_writer_rapid_writes()

    report = phase_correctness_and_latency()
    phase_fault_recovery(report)
    phase_observability(report)

    print("\n=== report ===")
    print(json.dumps(report, indent=2))
    with open("report.json", "w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2)
    print("wrote report.json")


if __name__ == "__main__":
    sys.exit(main())
