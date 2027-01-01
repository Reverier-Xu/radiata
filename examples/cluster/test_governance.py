#!/usr/bin/env python3
"""Governance and edge-case scenarios over the 9-instance demo cluster,
driven strictly from the operator seat: HTTP APIs plus container
lifecycle only. Complements test_cluster.py (data-plane convergence and
fault recovery) and test_lifecycle.py (merge/leave/partition lifecycle)
with the remaining public-surface features and their corner conditions:

Phases
------
S0 merge       - n2..n9 merge through the n1 bootstrap sequentially
S1 selectors   - label-selector queries converge to identical result
                 sets on every node (exists, =, !=, in, notin, !exists);
                 malformed selectors fail closed with 400
S2 removal     - conditional removal propagates as a tombstone (GET
                 404 everywhere), a stale expectation is rejected with
                 409, and a post-removal write converges again
S3 pagination  - a >64-resource catalog walks cleanly through cursor
                 paging on every node, in canonical order, with no
                 trailing empty page
S4 validation  - malformed names, labels, selectors, and reads of
                 absent names fail closed through the HTTP surface
S5 remove      - n2 signs a leave for n9. All survivors mark n9 left,
                 drop its sessions and reject rejoin without erasing
                 n9's local identity or data
S6 checkpoint  - survivors collect the leave, descriptor and binding.
                 n1 rotates its credential generation; an explicit merge
                 restores n9 with its original key

Run: python3 test_governance.py   (after ./down.sh && ./up.sh)
"""

import json
import random
import subprocess
import sys
import time
import urllib.error
import urllib.request

N = 9
BASE_PORT = 18080
BOOTSTRAP = {"bootstrap_http": "n1:8080", "bootstrap_wss": "wss://n1:9443"}


def http(method: str, node: int, path: str, body: dict | None = None, timeout: float = 10.0):
    url = f"http://127.0.0.1:{BASE_PORT + node}{path}"
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(url, data=data, method=method)
    if data:
        request.add_header("content-type", "application/json")
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.loads(response.read())


def http_status(method: str, node: int, path: str, body: dict | None = None, timeout: float = 10.0):
    """(status_code, parsed_body_or_None): HTTP errors are data, and
    the edge scenarios assert on exact failure statuses."""
    try:
        return 200, http(method, node, path, body, timeout)
    except urllib.error.HTTPError as error:
        raw = error.read().decode(errors="replace")
        try:
            return error.code, json.loads(raw)
        except json.JSONDecodeError:
            return error.code, None
    except (urllib.error.URLError, TimeoutError, OSError):
        return None, None


def try_http(method: str, node: int, path: str, body: dict | None = None, timeout: float = 5.0):
    status, payload = http_status(method, node, path, body, timeout)
    return payload if status == 200 else None


def podman(*args: str, check: bool = True):
    return subprocess.run(["podman", *args], capture_output=True, text=True, check=check)


def wait(predicate, description: str, deadline_s: float = 120):
    started = time.monotonic()
    while True:
        if predicate():
            print(f"[ok] {description} ({time.monotonic() - started:.1f}s)")
            return
        if time.monotonic() - started > deadline_s:
            raise SystemExit(f"deadline exceeded: {description}")
        time.sleep(0.5)


def statuses() -> dict:
    return {node: try_http("GET", node, "/status", timeout=3) for node in range(1, N + 1)}


def node_id(node: int) -> str:
    return http("GET", node, "/status")["node_id"]


def write_resource(writer: int, name: str, labels: dict) -> str:
    response = http("PUT", writer, f"/resources/{name}", {
        "type": "demo",
        "uri": f"radiata://demo/{name}",
        "labels": labels,
    })
    return response["version"]["digest"]


def version_of(node: int, name: str, deadline_s: float = 30) -> dict | None:
    """Polls one node's version view with a bound: right after a merge
    burst the runtime is still absorbing sync traffic, so a single 3s
    read can time out even though the record is already local."""
    started = time.monotonic()
    while True:
        status, payload = http_status("GET", node, f"/resources/{name}", timeout=3)
        if status == 200:
            return payload["version"]
        if status == 404:
            # An explicit absence is an answer: a removal tombstone
            # reads 404 and must return immediately.
            return None
        if time.monotonic() - started > deadline_s:
            return None
        time.sleep(0.2)


def converge(nodes: list[int], name: str, digest: str | None, deadline_s: float = 60):
    """digest=None converges on absence (a removal tombstone reads 404)."""
    started = time.monotonic()
    while True:
        pending = []
        for node in nodes:
            version = version_of(node, name)
            observed = None if version is None else version["digest"]
            if observed != digest:
                pending.append(node)
        if not pending:
            return time.monotonic() - started
        if time.monotonic() - started > deadline_s:
            raise SystemExit(f"{name} never converged on {pending}")
        time.sleep(0.05)


def selected_names(node: int, selector: str):
    status, payload = http_status("POST", node, "/resources/select", {"selector": selector})
    if status != 200:
        return status, None
    return 200, sorted(item["name"] for item in payload["items"])


def page_all(node: int, path: str, body: dict | None):
    """Walks one paged lane to the end; asserts no trailing empty page."""
    items, cursor, pages = [], None, 0
    while True:
        request = dict(body or {})
        if cursor is not None:
            request["cursor"] = cursor
        page = http("POST", node, path, request)
        items.extend(page["items"])
        pages += 1
        assert page["count"] > 0, "an empty page must never carry a continuation cursor"
        cursor = page.get("next")
        if cursor is None:
            return items, pages


def observed_member(node: int, subject: str, binding: dict | None) -> bool:
    """Missing evidence counts only on successful reads of the full survivor set."""
    status = try_http("GET", node, "/status", timeout=3)
    trust = try_http("GET", node, "/trust", timeout=3)
    if status is None or trust is None:
        return False
    observed = next((item for item in trust["items"] if item["node_id"] == subject), None)
    if observed != binding:
        return False
    members = status["member_statuses"]
    if binding is None or binding["has_leave"]:
        return status["members"] == N - 1 and subject not in members
    return status["members"] == N and members.get(subject) in ("reachable", "unreachable")


def phase_merge() -> None:
    print("=== S0 merge: n2..n9 merge through n1, one at a time ===")
    for node in range(2, N + 1):
        status, payload = http_status("POST", node, "/merge", BOOTSTRAP, timeout=120)
        assert status == 200 and payload and payload.get("merged"), \
            f"n{node} merge failed: {status} {payload}"
        print(f"[merge] n{node} merged")
    wait(lambda: all(
        (try_http("GET", node, "/status", timeout=3) or {}).get("members") == N
        for node in range(1, N + 1)
    ), f"every node observes {N} members")


def phase_selectors(report: dict) -> None:
    print("=== S1 selectors ===")
    catalog = {
        "demo.org/resources/sel-01": {"demo.org/labels/value": "alpha", "demo.org/labels/tier": "gold"},
        "demo.org/resources/sel-02": {"demo.org/labels/value": "alpha", "demo.org/labels/tier": "silver"},
        "demo.org/resources/sel-03": {"demo.org/labels/value": "beta", "demo.org/labels/tier": "gold"},
        "demo.org/resources/sel-04": {"demo.org/labels/value": "beta"},
        "demo.org/resources/sel-05": {"demo.org/labels/value": "gamma", "demo.org/labels/tier": "bronze"},
        "demo.org/resources/sel-06": {"demo.org/labels/value": "gamma"},
    }
    for index, (name, labels) in enumerate(catalog.items()):
        writer = 2 + (index % 3)  # writers n2..n4
        digest = write_resource(writer, name, labels)
        converge(list(range(1, N + 1)), name, digest)

    expectations = {
        "demo.org/labels/value=alpha": ["demo.org/resources/sel-01", "demo.org/resources/sel-02"],
        "demo.org/labels/value!=alpha": ["demo.org/resources/sel-03", "demo.org/resources/sel-04",
                                         "demo.org/resources/sel-05", "demo.org/resources/sel-06"],
        "demo.org/labels/tier in (gold,silver)": ["demo.org/resources/sel-01",
                                                  "demo.org/resources/sel-02",
                                                  "demo.org/resources/sel-03"],
        # Library semantics (k8s-consistent): notin also matches
        # resources that do not carry the key at all.
        "demo.org/labels/tier notin (gold,silver)": ["demo.org/resources/sel-04",
                                                    "demo.org/resources/sel-05",
                                                    "demo.org/resources/sel-06"],
        "demo.org/labels/tier": ["demo.org/resources/sel-01", "demo.org/resources/sel-02",
                                 "demo.org/resources/sel-03", "demo.org/resources/sel-05"],
        "!demo.org/labels/tier": ["demo.org/resources/sel-04", "demo.org/resources/sel-06"],
        "demo.org/labels/value=alpha demo.org/labels/tier=gold": ["demo.org/resources/sel-01"],
        "demo.org/labels/value=absent": [],
    }
    report["selectors"] = {}
    for selector, expected in expectations.items():
        results = {node: selected_names(node, selector) for node in range(1, N + 1)}
        for node, (status, names) in results.items():
            assert status == 200, f"selector {selector!r} failed on n{node}"
            # Only this phase's catalog is asserted: earlier phases may
            # have left their own demo resources in the shared store.
            names = [name for name in names if name.startswith("demo.org/resources/sel-")]
            assert names == sorted(expected), (
                f"selector {selector!r} mismatch on n{node}: {names} != {sorted(expected)}"
            )
        report["selectors"][selector] = expected
    print(f"[selectors] {len(expectations)} expressions identical on all {N} nodes")

    for malformed in ("", "demo.org/labels/value=", "value=alpha", "tier in ()"):
        status, _ = http_status("POST", 1, "/resources/select", {"selector": malformed})
        assert status == 400, f"selector {malformed!r} must fail closed, got {status}"
    print("[selectors] malformed expressions rejected with 400")


def phase_removal(report: dict) -> None:
    print("=== S2 conditional removal ===")
    name = "demo.org/resources/removable"
    write_digest = write_resource(3, name, {"demo.org/labels/value": "doomed"})
    converge(list(range(1, N + 1)), name, write_digest)

    # A converged non-writer removes with the writer's observed tuple:
    # conditional removal compares the exact version tuple, which is
    # identical everywhere after convergence.
    expected = version_of(5, name)
    assert expected and expected["digest"] == write_digest, \
        "the converged non-writer must observe the writer's exact tuple"
    status, payload = http_status("DELETE", 5, f"/resources/{name}", {"expected": expected})
    assert status == 200 and payload["removed"], f"removal failed: {status} {payload}"
    assert payload["version"]["removal"], "the accepted record must be the removal tombstone"
    removal_digest = payload["version"]["digest"]
    print(f"[removal] tombstone accepted on n5 (digest {removal_digest[:12]}..)")
    print(f"[diagnose] removal record: {payload['version']}")
    print(f"[diagnose] write record expected: {expected}")

    # The tombstone converges: every node reads the name as absent.
    started = time.monotonic()
    deadline = started + 120
    while True:
        pending = [node for node in range(1, N + 1) if version_of(node, name, deadline_s=3) is not None]
        if not pending:
            report["removal_propagation_s"] = time.monotonic() - started
            break
        if time.monotonic() > deadline:
            for node in pending:
                status, payload = http_status("GET", node, f"/resources/{name}", timeout=3)
                print(f"[diagnose] n{node} still holds: {status} {payload}")
            print(f"[diagnose] removal digest on n5: {removal_digest}")
            raise SystemExit(f"{name} absence never converged on {pending}")
        time.sleep(0.2)
    seconds = report["removal_propagation_s"]
    print(f"[removal] absence visible on all {N} nodes in {seconds:.2f}s")

    # Stale expectation: the same tuple no longer matches the local
    # winner (which is now the tombstone), so the removal must be
    # rejected with a conflict.
    status, _ = http_status("DELETE", 3, f"/resources/{name}", {"expected": expected})
    assert status == 409, f"stale removal must conflict, got {status}"

    # The register stays writable: a post-removal write converges.
    rewrite = write_resource(7, name, {"demo.org/labels/value": "reborn"})
    converge(list(range(1, N + 1)), name, rewrite)
    print("[removal] post-removal write converged on all nodes")


def phase_pagination(report: dict) -> None:
    print("=== S3 cursor pagination over a >64-resource catalog ===")
    count = 70
    names = [f"demo.org/resources/page-{index:03d}" for index in range(count)]
    for index, name in enumerate(names):
        digest = write_resource(4, name, {"demo.org/labels/value": f"v{index}"})
        converge(list(range(1, N + 1)), name, digest)

    for node in (1, 5, 9):
        items, pages = page_all(node, "/resources/select",
                                {"selector": "demo.org/labels/value", "limit": 64})
        walked = [item["name"] for item in items if item["name"].startswith("demo.org/resources/page-")]
        assert walked == names, f"cursor walk on n{node} lost or reordered the catalog"
        report[f"page_walk_n{node}"] = {"pages": pages, "items": len(items)}
    print(f"[pagination] {count} resources walked in canonical order on n1/n5/n9")


def phase_validation() -> None:
    print("=== S4 input validation edges ===")
    status, _ = http_status("PUT", 2, "/resources/plainname", {
        "type": "demo", "uri": "radiata://demo/plain",
    })
    assert status == 400, f"a bare name must be rejected, got {status}"

    status, _ = http_status("PUT", 2, "/resources/demo.org/resources/badlabel", {
        "type": "demo", "uri": "radiata://demo/bad",
        "labels": {"nodekey": "value"},
    })
    assert status == 400, f"a label key without a domain must be rejected, got {status}"

    status, _ = http_status("GET", 2, "/resources/demo.org/resources/never-written")
    assert status == 404, f"an absent name must read 404, got {status}"

    status, _ = http_status("DELETE", 2, "/resources/demo.org/resources/never-written", {
        "expected": {"timestamp_millis": 0, "writer": node_id(2), "digest": "00" * 32},
    })
    assert status is not None and 400 <= status < 500, \
        f"removing an absent name must fail closed, got {status}"

    status, _ = http_status("POST", 2, "/resources/select", {"selector": "no-such-key"})
    assert status == 400, f"a non-label selector key must be rejected, got {status}"
    print("[validation] malformed writes, reads, removals, and selectors all fail closed")


def assert_refused(status: int | None, payload: dict | None, description: str) -> None:
    # A remote refusal crosses the wire as AuthenticationFailed. Neither
    # token fetch failures nor network errors prove membership exclusion.
    assert status == 403 and (payload or {}).get("kind") in ("NotTrusted", "AuthenticationFailed"), \
        f"{description}: expected a membership refusal, got {status} {payload}"


def merge_must_fail(description: str) -> None:
    status, payload = http_status("POST", 9, "/merge", BOOTSTRAP, timeout=120)
    assert_refused(status, payload, description)
    assert http("GET", 9, "/status")["sessions"] == 0, f"{description}: n9 reconnected"


def phase_remove_member(report: dict) -> dict:
    print("=== S5 n2 signs a leave for n9 ===")
    subject = node_id(9)
    binding = next(item for item in http("GET", 1, "/trust")["items"] if item["node_id"] == subject)
    assert binding["algorithm"] and binding["public_key"] and binding["has_leave"] is False
    name = "demo.org/resources/before-remove"
    digest = write_resource(9, name, {"demo.org/labels/value": "kept"})
    converge(list(range(1, N + 1)), name, digest)

    # Removing another member needs no bootstrap role. Removing oneself
    # must not bypass the explicit identity replacement acknowledgement.
    status, _ = http_status("POST", 2, "/remove", {"node_id": node_id(2)})
    assert status == 400, f"self-removal must be refused, got {status}"
    started = time.monotonic()
    for _ in range(2):
        result = http("POST", 2, "/remove", {"node_id": subject})
        assert result["removed"], "repeating removal must still leave the same member departed"
    departed = {**binding, "has_leave": True}
    wait(lambda: all(observed_member(node, subject, departed) for node in range(1, N)),
         "all survivors exclude n9 and retain its leave and verification key")
    report["leave_propagation_s"] = time.monotonic() - started
    report["removed_subject"] = subject
    wait(lambda: (try_http("GET", 9, "/status") or {}).get("sessions") == 0,
         "n9's sessions closed", deadline_s=60)

    # The bootstrap learned the leave through sync. Its local dial must
    # fail with NotTrusted, and it must not admit n9 via /merge-token.
    status, payload = http_status("POST", 1, "/connect", {"node_id": subject, "endpoint": "wss://n9:9443"})
    assert status == 403 and (payload or {}).get("kind") == "NotTrusted", \
        f"dial to a left member must be refused locally, got {status} {payload}"
    merge_must_fail("warm merge")
    podman("kill", "n9")
    podman("start", "n9")
    wait(lambda: try_http("GET", 9, "/status") is not None, "n9 restarted")
    assert node_id(9) == subject, "removal replaced the remote identity"
    merge_must_fail("merge after restart")
    converge(list(range(1, N + 1)), name, digest)
    return binding


def phase_checkpoint(report: dict, binding: dict) -> None:
    print("=== S6 checkpoint collection and explicit readmission ===")
    subject = binding["node_id"]
    # The issuer must have a session to every remaining member. All
    # containers share the host clock, and S5 checked leave convergence.
    for peer in range(2, N):
        http("POST", 1, "/connect", {"node_id": node_id(peer), "endpoint": f"wss://n{peer}:9443"})
    status, payload = http_status("POST", 1, "/cleanup-checkpoint")
    assert status == 200 and isinstance(payload.get("watermark"), int) and payload["watermark"] >= 1, \
        f"checkpoint epoch failed: {status} {payload}"
    report["checkpoint_watermark"] = payload["watermark"]
    wait(lambda: all(observed_member(node, subject, None) for node in range(1, N)),
         "all survivors forgot n9's descriptor and key")

    # The old member-mode handshake used for recovery cannot substitute
    # for a new admission even once the leave itself has been forgotten.
    status, payload = http_status("POST", 9, "/connect", {
        "node_id": node_id(1), "endpoint": BOOTSTRAP["bootstrap_wss"],
    }, timeout=60)
    assert_refused(status, payload, "member-mode reconnect after collection")
    name = "demo.org/resources/after-checkpoint"
    digest = write_resource(2, name, {"demo.org/labels/value": "alive"})
    converge(list(range(1, N)), name, digest)
    assert http_status("GET", 9, f"/resources/{name}")[0] == 404, "n9 received data before rejoining"
    assert http("GET", 9, "/status")["sessions"] == 0, "checkpoint alone restored n9's sessions"

    # /merge fetches the current generation without rotating it. Reusing
    # n9's original admission cannot reactivate the collected identity.
    rotated = http("POST", 1, "/rotate-merge-token")
    assert rotated["rotated"] and rotated["node_id"] == node_id(1)
    result = http("POST", 9, "/merge", BOOTSTRAP, timeout=120)
    assert result["merged"] and result["peer"] == node_id(1) and node_id(9) == subject
    wait(lambda: all(observed_member(node, subject, binding) for node in range(1, N)),
         "survivors admitted n9 with its original key")
    converge(list(range(1, N + 1)), name, digest)
    report["readmitted_subject"] = node_id(9)


def main() -> None:
    random.seed(20260910)
    report: dict = {}

    wait(lambda: all(status is not None for status in statuses().values()),
         "all instances answer /status")

    phase_merge()
    phase_selectors(report)
    phase_removal(report)
    phase_pagination(report)
    phase_validation()
    binding = phase_remove_member(report)
    phase_checkpoint(report, binding)

    print("\n=== governance report ===")
    print(json.dumps(report, indent=2))
    with open("governance-report.json", "w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2)
    print("wrote governance-report.json")


if __name__ == "__main__":
    sys.exit(main())
