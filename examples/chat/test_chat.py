#!/usr/bin/env python3
"""Exercises the decentralized chat room example: a combinatorial matrix
of user operations over the 5-node chat cluster, driven strictly from
the user seat (HTTP commands) plus container lifecycle for disconnect,
reconnect, and offline-recipient scenarios.

Phases
------
C0 merge (star)   - c2..c5 merge through c1: one connection per node,
                    the library's recovery plane owns the topology; the
                    identity roster converges identically on every node
C1 identity pin   - every identity resource carries its own node's id
                    (pinned, never re-homed)
C2 announcements  - announcements created on different nodes converge
                    everywhere; invalid bodies fail closed
C3 dm & receipts  - delivery does NOT mean read: listing messages and
                    explicitly reading a DM each emit one receipt, even
                    when repeated
C4 dm offline     - a DM to a stopped node queues as `pending`, survives
                    the wait, flushes on return, and still gets its
                    user-driven receipt
C5 groups         - create/join converge; group fan-out reaches every
                    member; per-member receipts; an offline member's
                    copy queues and heals; a non-member receives nothing
C6 dissolve       - the removal tombstone converges (group reads gone on
                    every node), sends fail closed, re-dissolve is
                    idempotent
C7 chaos          - SIGKILL mid-flow with a queued DM, then a WSS link
                    cut followed by a DM - both converge with receipts

Run: python3 test_chat.py   (after ./up.sh)
"""

import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from link_fault import cut_link

NAME_PREFIX = os.environ.get("NAME_PREFIX", "")
NETWORK = os.environ.get("NETWORK", "radiata-chat")
N = 5
BASE_PORT = 19080
# The per-sample decision deadline the library's SLO claims are asserted
# against (see examples/cluster/test_slo.py for the full strata run).
SLO_DEADLINE_SECONDS = 10


def http(method: str, node: int, path: str, body: dict | None = None, timeout: float = 10.0):
    url = f"http://127.0.0.1:{BASE_PORT + node}{path}"
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(url, data=data, method=method)
    if data:
        request.add_header("content-type", "application/json")
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.loads(response.read())


def http_status(method: str, node: int, path: str, body: dict | None = None, timeout: float = 10.0):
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


# The container CLI the harness drives: CONTAINER_ENGINE selects the
# engine (podman locally, docker in CI); every flag used here exists in
# both.
ENGINE = os.environ.get("CONTAINER_ENGINE", "podman")


def podman(*args: str, check: bool = True):
    return subprocess.run([ENGINE, *args], capture_output=True, text=True, check=check)


def wait(predicate, description: str, deadline_s: float = 120):
    started = time.monotonic()
    while True:
        if predicate():
            print(f"[ok] {description} ({time.monotonic() - started:.1f}s)")
            return
        if time.monotonic() - started > deadline_s:
            raise SystemExit(f"deadline exceeded: {description}")
        time.sleep(0.5)


def user_of(node: int) -> str:
    return http("GET", node, "/whoami")["user"]


def node_id_of(node: int) -> str:
    return http("GET", node, "/whoami")["node_id"]


def sessions_via_status(node: int) -> int:
    # whoami carries no counters, so the mesh wait probes the node's
    # session count through /mesh-sessions.
    status, payload = http_status("GET", node, "/mesh-sessions", timeout=3)
    return payload.get("sessions", -1) if payload else -1


def degree_via_status(node: int) -> dict:
    # The connection-degree contract: the maintenance target the library
    # derives from the cluster size (or the operator override) and
    # whether the node holds at least that many sessions. The mesh's
    # steady state under this contract is a k-out graph, so the harness
    # waits on health and stability.
    status, payload = http_status("GET", node, "/mesh-sessions", timeout=3)
    return payload if status == 200 and payload else {}


def mesh_healthy(node: int) -> bool:
    return degree_via_status(node).get("healthy", False)


def roster(node: int) -> dict:
    return {entry["user"]: entry["node_id"] for entry in http("GET", node, "/identities")["identities"]}


def outbox_state(node: int, msg_id: str) -> str | None:
    for entry in http("GET", node, "/messages?box=outbox")["messages"]:
        if entry["msg_id"] == msg_id and entry["to_user"]:
            if entry["kind"] != "read":
                return entry["state"]
    return None


def wait_outbox_state(node: int, msg_id: str, expected: str, deadline_s: float = 30):
    wait(lambda: outbox_state(node, msg_id) == expected,
         f"u{node}'s outbox {msg_id} -> {expected}", deadline_s=deadline_s)


def phase_merge_and_mesh() -> None:
    print("=== C0 merge & mesh ===")
    # All four leaves merge concurrently: issuing a credential is
    # non-rotating and one live generation admits every subject, so the
    # merges race through the same bootstrap without serializing.
    def merge(node: int) -> None:
        deadline = time.monotonic() + 60
        while True:
            status, payload = http_status("POST", node, "/merge-chat",
                                          {"bootstrap_http": "c1:8080",
                                           "bootstrap_wss": "wss://c1:9443"},
                                          timeout=30)
            if status == 200 and payload and payload.get("merged"):
                return
            if status is not None and status != 502:
                raise SystemExit(f"c{node} merge failed permanently: {status} {payload}")
            if time.monotonic() > deadline:
                raise SystemExit(f"c{node} never merged")
            time.sleep(1)
    with ThreadPoolExecutor(max_workers=N - 1) as pool:
        list(pool.map(merge, range(2, N + 1)))
    print(f"[merge] c2..c{N} merged concurrently")
    # The merge star is the initial topology: the hub holds N-1 sessions
    # and every leaf its one bootstrap session. The connection-degree
    # maintenance plane may then densify the leaves toward the derived
    # target k(N) - routing and recovery are the library's job, the
    # business never meshes.
    wait(lambda: sessions_via_status(1) == N - 1,
         f"the hub holds {N - 1} sessions", deadline_s=60)
    wait(lambda: all(sessions_via_status(node) >= 1 for node in range(2, N + 1)),
         "every leaf holds at least its bootstrap hub session")
    wait(lambda: all(len(roster(node)) == N for node in range(1, N + 1)),
         "the identity roster converged on every node")


def phase_identity_pin() -> None:
    print("=== C1 identity pin ===")
    for node in range(1, N + 1):
        pinned = roster(node)[user_of(node)]
        assert pinned == node_id_of(node), \
            f"u{node}'s identity must be pinned to its own node"
    print(f"[identity] {N} identities pinned to their own nodes")


def phase_announcements() -> None:
    print("=== C2 announcements ===")
    http("POST", 1, "/announce", {"title": "welcome", "body": "chat is live"})
    http("POST", 3, "/announce", {"title": "maintenance", "body": "reboot at midnight"})
    expected = {"chat is live", "reboot at midnight"}
    wait(lambda: all(
        {a["body"] for a in http("GET", node, "/announcements")["announcements"]} == expected
        for node in range(1, N + 1)
    ), "both announcements converged on every node")
    for bad in ({"title": "ok", "body": ""}, {"title": "ok", "body": "x" * 201}):
        status, _ = http_status("POST", 2, "/announce", bad)
        assert status == 400, f"invalid announcement must fail closed, got {status}"
    print("[announcements] convergence and fail-closed validation ok")


def phase_dm_and_receipts(report: dict) -> None:
    print("=== C3 dm & user-driven receipts ===")
    # u1 -> u2 rides the direct hub edge.
    dm_started = time.monotonic()
    result = http("POST", 1, "/dm", {"to": "u2", "body": "hello u2"})
    assert result["state"] == "sent", f"an online peer must deliver: {result}"
    msg_id = result["msg_id"]

    # A delivered message is still unread: no receipt may exist before
    # the recipient executes the list command.
    assert outbox_state(1, msg_id) == "sent", "a delivered message must not be read yet"

    # The user views the messages: the list IS the read event, so the
    # receipt flows now.
    message, receipts = view_message(2, msg_id)
    assert message["body"] == "hello u2" and message["from_user"] == "u1"
    assert receipts == 1, "viewing must emit exactly one receipt"
    wait_outbox_state(1, msg_id, "read")
    dm_seconds = time.monotonic() - dm_started
    assert dm_seconds <= SLO_DEADLINE_SECONDS, \
        f"dm + receipt round trip took {dm_seconds:.1f}s, over the {SLO_DEADLINE_SECONDS}s SLO"
    report["dm_receipt_seconds"] = round(dm_seconds, 1)

    # A repeated view is receipt-idempotent: nothing unseen remains.
    again = http("GET", 2, "/messages?unread=true")
    assert again["receipts_sent"] == 0 and again["messages"] == [], \
        "a repeated view must not re-receipt"
    print("[dm] delivery, user-driven receipt, and idempotence verified")

    # Explicitly reading a fresh message must also emit just one receipt.
    dm2 = http("POST", 1, "/dm", {"to": "u2", "body": "second"})["msg_id"]
    # Admission can precede inbox persistence; /read is idempotent.
    wait(lambda: http("POST", 2, "/read", {"msg_id": dm2})["receipt_sent"] is True,
         "explicit read emits a receipt", deadline_s=30)
    wait_outbox_state(1, dm2, "read")
    repeated = http("POST", 2, "/read", {"msg_id": dm2})
    assert repeated["receipt_sent"] is False, f"re-reading must not emit a receipt: {repeated}"
    print("[dm] list-view receipt and explicit read both land")


def phase_dm_offline(report: dict) -> None:
    print("=== C4 dm to an offline node ===")
    podman("stop", "-t", "5", "c4")
    wait(lambda: podman("inspect", "-f", "{{.State.Status}}", "c4", check=False).stdout.strip() != "running",
         "c4 stopped")
    time.sleep(3)
    result = http("POST", 1, "/dm", {"to": "u4", "body": "while you were away"})
    assert result["state"] == "pending", f"an offline peer must queue: {result}"
    msg_id = result["msg_id"]
    assert outbox_state(1, msg_id) == "pending"

    podman("start", "c4")
    # The restarted node rejoins passively: its persisted member table
    # seeds the recovery plane, which dials the members back. No
    # operator merge is needed.
    wait(lambda: sessions_via_status(4) >= 1 and len(roster(4)) == N,
         "c4 rejoined through the recovery plane without operator action", deadline_s=120)
    flush_started = time.monotonic()
    flushed = http("POST", 1, "/flush")
    assert flushed["delivered"] >= 1, f"the flush must deliver the queued dm: {flushed}"
    wait_outbox_state(1, msg_id, "sent")

    # The recipient views and the receipt crosses the restart boundary.
    message, receipts = view_message(4, msg_id)
    assert message["body"] == "while you were away" and message["from_user"] == "u1"
    assert receipts == 1
    wait_outbox_state(1, msg_id, "read")
    offline_seconds = time.monotonic() - flush_started
    assert offline_seconds <= SLO_DEADLINE_SECONDS, \
        f"flush-to-read took {offline_seconds:.1f}s, over the {SLO_DEADLINE_SECONDS}s SLO"
    report["offline_dm"] = {
        "path": "queued-delivered-read",
        "flush_to_read_seconds": round(offline_seconds, 1),
    }
    print("[offline] queue -> flush -> deliver -> user-driven receipt all verified")


def prepare_hub_links(cleanup: ExitStack, restore: ExitStack) -> None:
    """Before joining, give each tested leaf a private bridge to c1 only.

    Published HTTP ports remain usable. Restoring the shared network later
    enables real WSS dials; it neither joins nor connects a Radiata node.
    """
    for leaf in (2, 3):
        bridge = f"{NETWORK}-leaf{leaf}-{uuid.uuid4().hex[:10]}"
        podman("network", "create", bridge)
        cleanup.callback(podman, "network", "rm", bridge)
        for node in (1, leaf):
            name = f"{NAME_PREFIX}c{node}"
            podman("network", "connect", "--alias", name, bridge, name)
            # Detach the leaf from the private link *before* restarting
            # the hub. Otherwise a recovered WSS session can use this link
            # and be silently severed by cleanup after the mesh settles.
            stack = cleanup if node == 1 else restore
            stack.callback(podman, "network", "disconnect", bridge, name)
        name = f"{NAME_PREFIX}c{leaf}"
        podman("network", "disconnect", NETWORK, name)
        restore.callback(podman, "network", "connect", NETWORK, name)


def phase_hub_death_recovery(report: dict, restore: ExitStack) -> None:
    """Lose the only path, queue in both directions, then restore the medium."""
    ids = {i: node_id_of(i) for i in range(1, N + 1)}
    hub = http("GET", 1, "/mesh-sessions")["links"]
    before = {}
    for leaf in (2, 3):
        links = http("GET", leaf, "/mesh-sessions")["links"]
        assert set(links) == {ids[1]} and ids[leaf] in hub, (leaf, links, hub)
        before[leaf] = links[ids[1]]["id"]
    print("=== C4b hub loss: a leaf reconnects through another member ===")
    # Cross-leaf traffic rides the hub's transparent relay (no direct
    # session between u2 and u3 exists in the star).
    pre = http("POST", 2, "/dm", {"to": "u3", "body": "relayed through the hub"})
    assert pre["state"] == "sent", f"the hub must relay leaf-to-leaf traffic: {pre}"
    wait_dm_read(3, pre["msg_id"], "relayed through the hub", sender=2)

    recovery_started = time.monotonic()
    podman("kill", "c1")
    wait(lambda: all(sessions_via_status(i) == 0 for i in (2, 3)),
         "both leaves lost their only session")
    queued = []
    for sender, recipient, body in [(2, 3, "isolated outbound"), (3, 2, "isolated inbound")]:
        dm = http("POST", sender, "/dm", {"to": f"u{recipient}", "body": body})
        assert dm["state"] == outbox_state(sender, dm["msg_id"]) == "pending", dm
        queued.append((sender, recipient, dm["msg_id"], body))

    restore.close()
    after = {}

    def reconnected():
        links = {i: http("GET", i, "/mesh-sessions")["links"] for i in range(2, N + 1)}
        for leaf in (2, 3):
            for peer in links:
                link = links[leaf].get(ids[peer])
                if (peer != leaf and link and link["id"] != before[leaf]
                        and ids[leaf] in links[peer]):
                    after[leaf] = {"peer": ids[peer], "session": link["id"]}
                    break
            else:
                return False
        return True

    wait(reconnected, "new, mutually visible non-hub sessions", deadline_s=180)
    for sender, recipient, msg_id, body in queued:
        wait_dm_read(recipient, msg_id, body, sender=sender)
    assert podman("inspect", "-f", "{{.State.Running}}", "c1").stdout.strip() == "false"
    report["hub_loss_evidence"] = {"hub": ids[1], "old_sessions": before,
                                   "new_sessions": after, "queued_then_read": [m[2] for m in queued]}

    # The hub restarts and heals back in through its persisted identity:
    # recovery gives it a route and the maintenance plane brings its
    # degree back to target. The budget covers several 30 s maintenance
    # ticks on a starved runner.
    podman("start", "c1")
    wait(lambda: sessions_via_status(1) >= 1 and len(roster(1)) == N,
         "the restarted hub rejoined and re-connected", deadline_s=240)
    back = http("POST", 2, "/dm", {"to": "u1", "body": "hub is back"})
    assert back["state"] == "sent", "a route to the hub must exist again"
    wait_dm_read(1, back["msg_id"], "hub is back", sender=2)
    # Includes the fault, queued traffic, network restoration and hub restart.
    report["hub_death_recovery_seconds"] = round(time.monotonic() - recovery_started, 1)
    # The connection-degree contract: every node settles at or above
    # its maintenance target and the session vector stops changing. The
    # steady state is a k-out mesh (recovery edges retire once the
    # maintenance edges anchor a node) and the degree of each node
    # follows the cluster size.
    samples: list[tuple[int, ...]] = []
    def topology_settled() -> bool:
        samples.append(tuple(sessions_via_status(node) for node in range(1, N + 1)))
        if len(samples) > 3:
            samples.pop(0)
        healthy = all(mesh_healthy(node) for node in range(1, N + 1))
        return (healthy
                and len(samples) == 3
                and len(set(samples)) == 1
                and min(samples[0]) >= 1)
    wait(topology_settled,
         "the degree mesh settles at or above every node's target", deadline_s=300)
    report["hub_death_recovery"] = "isolated-queued-reconnected-through-another-member-flushed"
    print("[hub loss] isolate queued both ways, recovered via another member, flushed, receipted")


def phase_groups(report: dict) -> None:
    print("=== C5 group chats ===")
    http("POST", 1, "/groups", {"name": "g1"})
    # A join is a read-modify-write over the locally converged group
    # resource, so each joiner waits for the group to converge first.
    wait(lambda: any(g["name"] == "g1" for g in http("GET", 2, "/groups")["groups"]),
         "g1 converged to u2")
    http("POST", 2, "/groups/g1/join")
    wait(lambda: any(g["name"] == "g1" and "u2" in g["members"]
                     for g in http("GET", 3, "/groups")["groups"]),
         "u2's join converged to u3")
    http("POST", 3, "/groups/g1/join")
    expected_members = {"u1", "u2", "u3"}
    wait(lambda: all(
        expected_members.issubset(set(next(
            (g["members"] for g in http("GET", node, "/groups")["groups"] if g["name"] == "g1"),
            [],
        )))
        for node in range(1, N + 1)
    ), "g1's roster converged on every node")

    # Duplicate join is idempotent; unknown groups fail closed.
    assert http("POST", 2, "/groups/g1/join")["already"] is True
    status, _ = http_status("POST", 2, "/groups/nope/join")
    assert status == 404, f"joining an unknown group must 404, got {status}"

    # Fan-out: the sender derives recipients from the group resource.
    sent = http("POST", 1, "/groups/g1/send", {"body": "standup in five"})
    assert sent["recipients"]["u2"]["state"] == "sent"
    assert sent["recipients"]["u3"]["state"] == "sent"
    dm_ids = {user: payload["msg_id"] for user, payload in sent["recipients"].items()}

    # Per-member user-driven receipts.
    for node in (2, 3):
        message, receipts = view_message(node, dm_ids[f"u{node}"])
        assert message["group"] == "g1" and message["body"] == "standup in five"
        assert receipts >= 1
    wait_outbox_state(1, dm_ids["u2"], "read")
    wait_outbox_state(1, dm_ids["u3"], "read")
    print("[group] fan-out and per-member receipts verified")

    # A non-member receives nothing from the group plane.
    http("GET", 4, "/messages?box=inbox")
    http("POST", 1, "/groups/g1/send", {"body": "u4 must not see this"})
    time.sleep(3)
    after = http("GET", 4, "/messages?box=inbox")["messages"]
    assert not any(m["body"] == "u4 must not see this" for m in after), \
        "a non-member must never receive group traffic"

    # An offline member's copy queues and heals (the group resource is
    # judged on the SENDER; the member's absence queues, never drops).
    podman("stop", "-t", "5", "c3")
    time.sleep(3)
    sent = http("POST", 1, "/groups/g1/send", {"body": "offline member check"})
    assert sent["recipients"]["u2"]["state"] == "sent"
    assert sent["recipients"]["u3"]["state"] == "pending"
    offline_id = sent["recipients"]["u3"]["msg_id"]
    podman("start", "c3")
    wait(lambda: sessions_via_status(3) >= 1 and len(roster(3)) == N and mesh_healthy(3),
         "c3 back online", deadline_s=240)
    flushed = http("POST", 1, "/flush")
    assert flushed["delivered"] >= 1, f"the queued group copy must flush: {flushed}"
    message, _ = view_message(3, offline_id)
    assert message["group"] == "g1" and message["body"] == "offline member check"
    wait_outbox_state(1, offline_id, "read")
    report["group_offline_member"] = "queued-delivered-read"
    print("[group] offline member copy queued, flushed, and receipted")


def phase_dissolve() -> None:
    print("=== C6 dissolve ===")
    http("POST", 1, "/groups/g1/dissolve")
    # The removal tombstone converges: every node reads the group gone.
    wait(lambda: all(
        next((g for g in http("GET", node, "/groups")["groups"] if g["name"] == "g1"), None) is None
        for node in range(1, N + 1)
    ), "the dissolved group reads gone on every node")
    status, _ = http_status("POST", 2, "/groups/g1/send", {"body": "after dissolve"})
    assert status == 404, f"sending to a dissolved group must fail closed, got {status}"
    again = http("POST", 1, "/groups/g1/dissolve")
    assert again["already"] is True, "re-dissolving must be idempotent"
    print("[dissolve] tombstone convergence, fail-closed sends, idempotence")


def cut_chat_link(preferred: int) -> int:
    """Cut a current c1 edge; recovery need not restore the last peer."""
    ids = {node: node_id_of(node) for node in range(1, N + 1)}
    candidates = [preferred] + [node for node in ids if node not in (1, preferred)]
    recipient = preferred

    def connected():
        nonlocal recipient
        peers = http("GET", 1, "/mesh-sessions")["peers"]
        for node in candidates:
            if ids[node] in peers and ids[1] in http("GET", node, "/mesh-sessions")["peers"]:
                recipient = node
                return True
        return False

    wait(connected, "c1 has a mutually visible session to cut", deadline_s=60)
    cut_link(1, recipient, ids, http, prefix=f"{NAME_PREFIX}c", network=NETWORK,
             sessions_path="/mesh-sessions")
    return recipient


def view_message(recipient: int, msg_id: str, deadline_s: float = 30, *, sender=None):
    """Admission precedes persistence. Keep the first view that actually read this ID."""
    found = None

    def viewable():
        nonlocal found
        view = http("GET", recipient, "/messages?unread=true")
        for message in view["messages"]:
            if message["msg_id"] == msg_id:
                found = message, view["receipts_sent"]
                return True
        if sender is not None and outbox_state(sender, msg_id) == "pending":
            http("POST", sender, "/flush")
        return False

    wait(viewable, f"u{recipient} received {msg_id}", deadline_s=deadline_s)
    return found


def wait_receipt(sender: int, recipient: int, msg_id: str) -> None:
    """Retry only while the recipient still has this exact pending receipt."""
    def receipted():
        if outbox_state(sender, msg_id) == "read":
            return True
        outbox = http("GET", recipient, "/messages?box=outbox")["messages"]
        if any(m.get("original_msg_id") == msg_id and m["to_user"] == f"u{sender}"
               and m["kind"] == "read" and m["state"] == "pending" for m in outbox):
            http("POST", recipient, "/flush")
        return False

    wait(receipted, f"u{sender}'s outbox {msg_id} -> read", deadline_s=60)


def wait_dm_read(recipient: int, msg_id: str, body: str, *, sender: int = 1) -> None:
    """Drive the existing DM and its user-triggered receipt, never a new DM."""
    message, _ = view_message(recipient, msg_id, 60, sender=sender)
    assert message["from_user"] == f"u{sender}" and message["body"] == body
    wait_receipt(sender, recipient, msg_id)
    inbox = http("GET", recipient, "/messages?box=inbox")["messages"]
    copies = [m for m in inbox if m["body"] == body or m["msg_id"] == msg_id]
    assert len(copies) == 1, f"{msg_id}: {len(copies)} copies of {body!r}"
    assert copies[0]["msg_id"] == msg_id and copies[0]["body"] == body


def phase_chaos(report: dict) -> None:
    print("=== C7 chaos: SIGKILL, session disconnect, mid-gap traffic ===")
    # SIGKILL c2 while a DM is being queued for it.
    podman("kill", "c2")
    time.sleep(3)
    queued = http("POST", 1, "/dm", {"to": "u2", "body": "sent into the void"})
    assert queued["state"] == "pending"
    podman("start", "c2")
    wait(lambda: sessions_via_status(2) >= 1 and len(roster(2)) == N and mesh_healthy(2),
         "c2 re-meshed after SIGKILL", deadline_s=240)
    wait_dm_read(2, queued["msg_id"], "sent into the void")
    print("[chaos] SIGKILL -> queued dm -> healed -> receipted")

    # Session-level disconnect: the edge is gone on purpose, and the
    # "any one route" contract covers delivery - the message either goes
    # out over an alternate route immediately or queues and flushes.
    recipient = cut_chat_link(preferred=3)
    during_gap = http("POST", 1, "/dm", {"to": f"u{recipient}", "body": "across the gap"})
    assert during_gap["state"] in ("pending", "sent"), during_gap
    wait_dm_read(recipient, during_gap["msg_id"], "across the gap")
    wait(lambda: mesh_healthy(1) and mesh_healthy(recipient), "both cut endpoints healthy", deadline_s=120)
    report["chaos"] = "kill+disconnect all healed"
    print("[chaos] session disconnect survived, mid-gap traffic delivered and receipted")


def phase_validation() -> None:
    print("=== C8 validation edges ===")
    status, _ = http_status("POST", 1, "/dm", {"to": "nobody", "body": "hi"})
    assert status == 404, f"dm to an unknown user must 404, got {status}"
    status, _ = http_status("POST", 1, "/groups", {"name": "dup-group"})
    assert status == 200
    status, _ = http_status("POST", 1, "/groups", {"name": "dup-group"})
    assert status == 409, f"a duplicate group must conflict, got {status}"
    status, _ = http_status("POST", 1, "/groups", {"name": "Bad_Name"})
    assert status == 400, f"an invalid group name must 400, got {status}"
    print("[validation] unknown users, duplicate groups, and bad names fail closed")


def main() -> None:
    report: dict = {}
    Path("chat-report.json").unlink(missing_ok=True)
    with ExitStack() as cleanup, ExitStack() as restore:
        prepare_hub_links(cleanup, restore)
        phase_merge_and_mesh()
        phase_identity_pin()
        phase_announcements()
        phase_dm_and_receipts(report)
        phase_hub_death_recovery(report, restore)
    phase_dm_offline(report)
    phase_groups(report)
    phase_dissolve()
    phase_chaos(report)
    phase_validation()

    print("\n=== chat report ===")
    print(json.dumps(report, indent=2))
    with open("chat-report.json", "w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2)
    print("wrote chat-report.json")


if __name__ == "__main__":
    sys.exit(main())
