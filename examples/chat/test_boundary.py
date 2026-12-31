#!/usr/bin/env python3
"""Boundary-condition suite for the chat example, driven from the user
seat (HTTP) over the real 5-node mesh: content edges of the data plane
(chunked large bodies, unicode, empty bodies), validation cliffs of the
metadata plane (exact-boundary titles, names, label budgets), burst and
idempotence edges of the receipt plane, and mesh hygiene after all of
it.

Complements test_chat.py: that matrix proves the scenario contracts;
this one pins the edges.

Run: python3 test_boundary.py   (after ./up.sh and a joined star)
"""

import json
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from test_chat import NAME_PREFIX, cut_chat_link, node_id_of, podman, wait_dm_read

N = 5
BASE_PORT = 19080
CHUNK_BYTES = 32 * 1024  # the wire's per-chunk payload cap


def http(method: str, node: int, path: str, body=None, timeout: float = 30.0):
    url = f"http://127.0.0.1:{BASE_PORT + node}{path}"
    data = json.dumps(body).encode() if isinstance(body, dict) else body
    request = urllib.request.Request(url, data=data, method=method)
    if isinstance(body, dict):
        request.add_header("content-type", "application/json")
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.loads(response.read())


def http_status(method: str, node: int, path: str, body=None, timeout: float = 30.0):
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


def wait(predicate, description: str, deadline_s: float = 60):
    started = time.monotonic()
    while True:
        if predicate():
            print(f"[ok] {description} ({time.monotonic() - started:.1f}s)")
            return
        if time.monotonic() - started > deadline_s:
            raise SystemExit(f"deadline exceeded: {description}")
        time.sleep(0.5)


def inbox(node: int, unread: bool = False):
    query = "?unread=true" if unread else ""
    return http("GET", node, f"/messages{query}")


def outbox_state(node: int, msg_id: str):
    for entry in http("GET", node, "/messages?box=outbox")["messages"]:
        if entry["msg_id"] == msg_id and entry.get("to_user"):
            if entry["kind"] != "read":
                return entry["state"]
    return None


def wait_outbox_state(node: int, msg_id: str, expected: str, deadline_s: float = 30):
    wait(lambda: outbox_state(node, msg_id) == expected,
         f"u{node}'s outbox {msg_id} -> {expected}", deadline_s=deadline_s)


def wait_viewable(node: int, msg_id: str, deadline_s: float = 30):
    """Waits until `msg_id` is viewable in the recipient's inbox, then
    returns that message.

    The `/dm` verdict reads `sent` on the wire admission ack, which
    proves current-process admission only: the chunk pump and the
    receiver's store write complete asynchronously afterwards. A large
    body spans many wire chunks, so it becomes viewable well after the
    sender's HTTP call returns. Viewability must therefore be waited
    for; the body comparison stays byte-exact, so a truncated or
    reordered chunk sequence still fails (it either never decodes into
    the inbox, or decodes wrong).
    """
    seen = {}

    def probe():
        match = [m for m in inbox(node, unread=True)["messages"]
                 if m["msg_id"] == msg_id]
        if not match:
            return False
        seen["message"] = match[0]
        return True

    wait(probe, f"u{node}'s inbox {msg_id} becomes viewable", deadline_s=deadline_s)
    return seen["message"]


def b_empty_body_dm():
    """An empty body is legal chat content: delivered, viewable, receipted.
    The data plane carries bytes; validation is the sender's job."""
    result = http("POST", 1, "/dm", {"to": "u2", "body": ""})
    assert result["state"] == "sent", f"empty body must deliver: {result}"
    wait_viewable(2, result["msg_id"])
    wait_outbox_state(1, result["msg_id"], "read")
    print("[b1] empty-body dm delivers, views, receipts")


def b_whitespace_body_dm():
    result = http("POST", 1, "/dm", {"to": "u2", "body": "   \n\t  "})
    assert result["state"] == "sent", f"whitespace body must deliver: {result}"
    message = wait_viewable(2, result["msg_id"])
    assert message["body"] == "   \n\t  ", "whitespace must round-trip exactly"
    wait_outbox_state(1, result["msg_id"], "read")
    print("[b2] whitespace-only body round-trips byte-exact")


def b_unicode_body_dm():
    body = "héllo 世界 🌍🚀 テスト — dashes — emoji 👍🏽"
    result = http("POST", 1, "/dm", {"to": "u3", "body": body})
    assert result["state"] == "sent", f"unicode body must deliver: {result}"
    message = wait_viewable(3, result["msg_id"])
    assert message["body"] == body, \
        f"unicode must round-trip byte-exact through chunking, got {message['body']!r}"
    wait_outbox_state(1, result["msg_id"], "read")
    print("[b3] unicode/emoji body round-trips byte-exact")


def b_multichunk_large_dm():
    """A body larger than several wire chunks must arrive byte-exact: the
    chunk sequence, its ordering, and the end frame all carry real weight
    here."""
    # 100_000 CJK code points encode to ~300 KiB, ten wire slices at the
    # 32 KiB chunk bound.
    body = "".join(chr(0x4E00 + (i % 5000)) for i in range(100_000))
    chunks = -(-len(body.encode()) // CHUNK_BYTES)
    assert chunks > 3, f"the sample must exceed three chunks, got {chunks}"
    started = time.monotonic()
    result = http("POST", 1, "/dm", {"to": "u2", "body": body}, timeout=60)
    assert result["state"] == "sent", f"the large body must deliver: {result['state']}"
    message = wait_viewable(2, result["msg_id"])
    assert message["body"] == body, \
        f"large body corrupted in transit: {len(message['body'])} vs {len(body)}"
    wait_outbox_state(1, result["msg_id"], "read")
    seconds = time.monotonic() - started
    assert seconds <= 10, f"large dm round trip {seconds:.1f}s exceeds the 10s SLO"
    print(f"[b4] {len(body.encode()) // 1024} KiB ({chunks} chunks) multi-chunk dm "
          f"round-trips byte-exact ({seconds:.1f}s)")


def b_oversized_http_body():
    """Beyond the HTTP layer's body limit the request fails closed with a
    typed status and the node stays healthy."""
    huge = {"to": "u2", "body": "x" * (3 * 1024 * 1024)}
    status, _ = http_status("POST", 1, "/dm", huge, timeout=60)
    assert status in (400, 413, 422), f"an oversized body must fail closed, got {status}"
    who = http_status("GET", 1, "/whoami")
    assert who[0] == 200, "the node must stay healthy after the oversized body"
    print(f"[b5] oversized http body fails closed ({status}) without hurting the node")


def b_announcement_boundaries():
    # Body: the exact 200-byte boundary is accepted, one more is not.
    body_200 = "b" * 200
    http("POST", 2, "/announce", {"title": "edge-exact", "body": body_200})
    status, _ = http_status("POST", 2, "/announce", {"title": "edge-over", "body": "b" * 201})
    assert status == 400, f"body 201 must 400, got {status}"
    # Title: exactly 32 lowercase chars is accepted, 33 is not.
    title_32 = "a" * 32
    http("POST", 3, "/announce", {"title": title_32, "body": "boundary title"})
    status, _ = http_status("POST", 3, "/announce", {"title": "a" * 33, "body": "over"})
    assert status == 400, f"title 33 must 400, got {status}"
    # Uppercase titles are outside the component grammar.
    status, _ = http_status("POST", 3, "/announce", {"title": "Upper", "body": "x"})
    assert status == 400, f"uppercase title must 400, got {status}"
    wait(lambda: all(
        any(a["body"] == body_200 for a in http("GET", n, "/announcements")["announcements"])
        for n in range(1, N + 1)
    ), "the 32-char-title announcement converged everywhere")
    print("[b6] announcement title/body boundaries: exact accepted, over rejected")


def b_group_name_boundaries():
    name_32 = "g" * 32
    status, _ = http_status("POST", 1, "/groups", {"name": name_32})
    assert status == 200, f"a 32-char group name must be accepted, got {status}"
    status, _ = http_status("POST", 1, "/groups", {"name": "g" * 33})
    assert status == 400, f"a 33-char group name must 400, got {status}"
    status, _ = http_status("POST", 1, "/groups", {"name": ""})
    assert status == 400, f"an empty group name must 400, got {status}"
    print("[b7] group name boundaries: exact accepted, over and empty rejected")


def b_self_dm():
    """A dm addressed to the sender resolves deterministically and never
    wedges the node."""
    status, payload = http_status("POST", 1, "/dm", {"to": "u1", "body": "note to self"})
    assert status in (200, 400, 422, 404), f"unexpected self-dm outcome: {status} {payload}"
    who = http_status("GET", 1, "/whoami")
    assert who[0] == 200, "the node must stay healthy after a self-dm"
    print(f"[b8] self-dm resolves deterministically (status {status}), node healthy")


def b_receipt_plane_edges():
    # Reading an unknown or already-seen message id is typed and succeeds
    # without a receipt.
    status, payload = http_status("POST", 2, "/read", {"msg_id": "m-does-not-exist"})
    assert status == 200 and payload["receipt_sent"] is False, \
        f"unknown read must resolve without a receipt: {status} {payload}"
    # Flushing an empty outbox is idempotent (u5 never sent anything in
    # the scenario matrix, so its outbox is guaranteed empty here).
    flushed = http("POST", 5, "/flush")
    assert flushed["delivered"] == 0, f"an empty outbox must flush zero: {flushed}"
    # Stop the author before the first view so the receipt must queue.
    author = node_id_of(4)
    result = http("POST", 4, "/dm", {"to": "u5", "body": "offline receipt"})
    assert result["state"] == "sent", result
    msg_id = result["msg_id"]
    podman("stop", "-t", "5", f"{NAME_PREFIX}c4")
    try:
        wait(lambda: author not in http("GET", 5, "/mesh-sessions")["peers"],
             "u5 no longer has a session to the author")
        wait_viewable(5, msg_id)
        pending = [m for m in http("GET", 5, "/messages?box=outbox")["messages"]
                   if m["kind"] == "read" and m.get("original_msg_id") == msg_id
                   and m["state"] == "pending"]
        assert len(pending) == 1 and pending[0]["to_node"] == author, pending
    finally:
        podman("start", f"{NAME_PREFIX}c4")
    wait(lambda: sessions_via(4) >= 1, "u4 reconnected", deadline_s=120)
    assert outbox_state(4, msg_id) == "sent"
    flushed = http("POST", 5, "/flush")
    assert flushed["delivered"] >= 1, flushed
    wait_outbox_state(4, msg_id, "read")
    assert any(m["msg_id"] == pending[0]["msg_id"] and m["state"] == "sent"
               for m in http("GET", 5, "/messages?box=outbox")["messages"])
    print("[b9] unknown read and empty flush are no-ops; queued receipt reaches the author")


def b_concurrent_burst():
    """Twenty concurrent dms over one direct session: every send admits,
    every body arrives whole, every receipt lands exactly once."""
    bodies = {f"burst-{i:02d}": f"payload {i:02d}" for i in range(20)}
    def send(item):
        name, body = item
        return http("POST", 1, "/dm", {"to": "u2", "body": body})["msg_id"]
    with ThreadPoolExecutor(max_workers=20) as pool:
        msg_ids = list(pool.map(send, bodies.items()))
    assert all(outbox_state(1, m) in ("sent", "read") for m in msg_ids), \
        "every burst dm must leave the outbox as sent"
    # The ack is admission-only, and each listing consumes the read event
    # for whatever it shows, so completeness accumulates across polls:
    # every distinct message must arrive with its own body, and the
    # receipts fired over those polls must total exactly one per message.
    ids = set(msg_ids)
    expected = dict(zip(msg_ids, bodies.values()))
    received = {}
    receipts = 0

    def probe():
        nonlocal receipts
        view = inbox(2, unread=True)
        receipts += view["receipts_sent"]
        received.update((m["msg_id"], m["body"]) for m in view["messages"]
                        if m["msg_id"] in ids)
        return received.keys() == ids

    wait(probe, "all twenty burst dms arrive whole", deadline_s=60)
    assert received == expected, \
        f"the burst must arrive complete and unmixed: {len(received)}/20"
    assert receipts == 20, \
        f"exactly twenty receipts must flow, got {receipts}"
    wait(lambda: all(outbox_state(1, m) == "read" for m in msg_ids),
         "all twenty burst dms read", deadline_s=60)
    print("[b10] 20-dm concurrent burst: complete delivery, 20 receipts, no loss")


def b_rapid_disconnect_loop():
    """Three rounds of purposeful session loss followed by an immediate
    send. A send racing the teardown can be lost - the data plane is
    at-most-once and the admission ack is not a delivery guarantee - so
    the sender re-drives exactly as the documented customer pattern:
    poll, re-drive the pending outbox entry on silence, assert eventual
    convergence. The retry goes through /flush, never a fresh /dm: each
    /dm mints a new msg_id, so a retry after a slow (not lost) first
    send would land a second independent copy that the receiver's
    per-msg_id dedup cannot absorb - exactly-once needs one id per
    logical message. No round may wedge the mesh, and every accepted
    message lands exactly once."""
    for round_index in range(3):
        recipient = cut_chat_link(preferred=2)
        marker = f"gap round {round_index}"
        result = http("POST", 1, "/dm", {"to": f"u{recipient}", "body": marker})
        assert result["state"] in ("pending", "sent"), result
        wait_dm_read(recipient, result["msg_id"], marker)
        wait(lambda: sessions_via(recipient) >= 1,
             f"round {round_index}: c{recipient} connected", deadline_s=60)
    print("[b11] 3x disconnect+immediate-send rounds converged via the retry pattern")


def sessions_via(node: int):
    status, payload = http_status("GET", node, "/mesh-sessions", timeout=3)
    return payload.get("sessions", -1) if payload else -1


def b_malformed_json():
    status, _ = http_status("POST", 1, "/dm", b"{not json", timeout=15)
    assert status in (400, 415, 422), f"malformed json must fail closed, got {status}"
    status, _ = http_status("GET", 1, "/whoami")
    assert status == 200, "the node must stay healthy after malformed json"
    print("[b12] malformed json fails closed, node healthy")


def b_mesh_hygiene():
    """After every edge case above the cluster still converges ordinary
    traffic everywhere: the boundaries hurt nothing but the request."""
    http("POST", 5, "/announce", {"title": "still-alive", "body": "hygiene probe"})
    wait(lambda: all(
        any(a["body"] == "hygiene probe" for a in http("GET", n, "/announcements")["announcements"])
        for n in range(1, N + 1)
    ), "the hygiene announcement converged on every node")
    print("[b13] mesh hygiene: ordinary convergence intact after all edges")


def main() -> None:
    started = time.monotonic()
    b_empty_body_dm()
    b_whitespace_body_dm()
    b_unicode_body_dm()
    b_multichunk_large_dm()
    b_oversized_http_body()
    b_announcement_boundaries()
    b_group_name_boundaries()
    b_self_dm()
    b_receipt_plane_edges()
    b_concurrent_burst()
    b_rapid_disconnect_loop()
    b_malformed_json()
    b_mesh_hygiene()
    report = {"boundary_checks": 13, "seconds": round(time.monotonic() - started, 1)}
    print("\n=== boundary report ===")
    print(json.dumps(report, indent=2))
    with open("boundary-report.json", "w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2)
    print("wrote boundary-report.json")


if __name__ == "__main__":
    sys.exit(main())
