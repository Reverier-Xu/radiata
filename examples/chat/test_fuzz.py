#!/usr/bin/env python3
"""Scenario fuzz harness for the chat example cluster.

Model-driven stateful fuzzing over the chat HTTP surface: a random
(but seed-reproducible) sequence of atomic cluster operations (merge,
leave, disconnect, restart, dm, group traffic, node labeling) with a
DUAL assertion after every operation by default:

  1. STATE: the cluster's observable state (rosters, sessions, labels,
     messages, resource views) converges to what the operation's entry
     in the state map says it must be, within a bounded deadline.
  2. PATH: the node logs (parsed from container logs) contain the
     semantic path events the state map requires, so a green final
     state reached through a wrong execution path fails the run.

Run:
  FUZZ=1 ./up.sh
  python3 test_fuzz.py --seed 7 --ops 60
  ./down.sh && FUZZ=1 ./up.sh
  python3 test_fuzz.py --seed 1234 --ops 60

A positive --no-wait-prob selects exploration, not acceptance. Final
state checks cannot establish skipped operation-time events.

On any violation the harness prints the seed, the full operation
history, the failing assertion, and the relevant audit-log excerpts.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import random
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from link_fault import cut_link

# Same env knobs as up.sh: the harness must address exactly the mesh the
# launcher started, at any cluster size and port offset.
BASE_HTTP_PORT = int(os.environ.get("BASE_HTTP_PORT", "19080"))
N = int(os.environ.get("N", "5"))
# Container names carry the parallel-mesh prefix (hostnames stay c$i).
NAME_PREFIX = os.environ.get("NAME_PREFIX", "")
NETWORK = os.environ.get("NETWORK", "radiata-chat")
# The container CLI the harness drives: CONTAINER_ENGINE selects the
# engine (podman locally, docker in CI); the log and lifecycle flags used
# here exist in both.
ENGINE = os.environ.get("CONTAINER_ENGINE", "podman")
POLL = 0.5

# The hub's fixed merge limiter admits 16 handshakes per source per
# 60 s window, and on a single-host mesh every container's dial shares
# one normalized source address: the deterministic pre-merge fan-in is
# paced in waves that fit the window, so no merge rides its per-merge
# retry deadline into a timing-dependent rejection. One under the
# limit covers handshake retries inside a single merge command.
MERGE_WINDOW_S = 61.0
MERGE_WAVE = 15


class HarnessError(Exception):
  """One fuzz violation: carries the seed, history, and reason."""


def http(node: int, method: str, path: str, body: dict | None = None, timeout: float = 5):
  """One HTTP call to node's chat API; returns (status, payload-or-None)."""
  url = f"http://127.0.0.1:{BASE_HTTP_PORT + node}{path}"
  data = None if body is None else json.dumps(body).encode()
  request = urllib.request.Request(url, data=data, method=method)
  if data is not None:
    request.add_header("Content-Type", "application/json")
  try:
    with urllib.request.urlopen(request, timeout=timeout) as response:
      return response.status, json.loads(response.read() or b"{}")
  except urllib.error.HTTPError as error:
    payload = error.read()
    try:
      return error.code, json.loads(payload or b"{}")
    except json.JSONDecodeError:
      return error.code, {}
  except (urllib.error.URLError, TimeoutError, OSError):
    return 0, None


def podman_logs(node: int, since_epoch: float) -> str:
  """The node's container logs newer than `since_epoch` (unix seconds)."""
  # RFC3339 with sub-second precision: podman accepts a raw unix epoch
  # but engines differ, and truncation to whole seconds could admit a
  # pre-operation line into a path assertion.
  since = datetime.datetime.fromtimestamp(
    since_epoch, datetime.timezone.utc
  ).isoformat()
  result = subprocess.run(
    [ENGINE, "logs", "--since", since, f"{NAME_PREFIX}c{node}"],
    capture_output=True,
    text=True,
    check=False,
  )
  if result.returncode:
    raise HarnessError(f"c{node} logs failed: {result.stderr}")
  return re.sub(r"\x1b\[[0-9;]*m", "", result.stdout + result.stderr)


def log_stream_stale(node: int, since: float) -> bool:
  """The node's newest log line predates the operation: the container's
  log stream died mid-run (single-host container logging is lossy:
  full-debug host-wide windows, per-stream deaths), so a missing path
  line is unverifiable and does not count as a violation. A live stream
  always carries at least the operation's own audit lines."""
  result = subprocess.run(
    [ENGINE, "logs", "--tail", "1", f"{NAME_PREFIX}c{node}"],
    capture_output=True,
    text=True,
    check=False,
  )
  match = re.search(r"(\d{4}-\d{2}-\d{2}T[\d:.]+)", result.stdout + result.stderr)
  if result.returncode != 0 or not match:
    return True
  stamp = datetime.datetime.fromisoformat(match.group(1).replace("Z", "+00:00"))
  return stamp.timestamp() < since


def path_lines(log_text: str, needle) -> list[str]:
  """Log lines containing `needle` (stable event text; a tuple matches any)."""
  needles = (needle,) if isinstance(needle, str) else tuple(needle)
  return [line for line in log_text.splitlines() if any(n in line for n in needles)]


class Model:
  """The expected-state map: what the cluster must look like, per node.

  The model is the operation-driven truth: every mutation updates it and
  every checkpoint compares the live cluster against it. Anything the
  live cluster cannot express (watermark tables, journal state) is
  verified through the audit PATH assertions instead.
  """

  def __init__(self, n: int):
    self.n = n
    # The preflight ids survive restarts; nodes that leave never return.
    self.node_ids: dict[int, str] = {}
    self.alive: set[int] = set(range(1, n + 1))  # nodes running
    self.merged: set[int] = {1}                  # members of the cluster
    self.left: set[int] = set()                  # nodes that left: gone for the run
    self.labels: dict[int, dict[str, str]] = {i: {} for i in self.alive}
    self.label_revisions: dict[int, int] = {}  # latest write or removal per owner
    self.group_exists = False                    # g-fuzz created somewhere
    self.group_members: set[int] = set()         # users in the g-fuzz roster
    # Count cuts, not sampled operations or repeated checkpoint polls.
    self.existing_edge_cuts = 0
    self.isolating_cuts = 0
    self.cuts_with_verified_post_cut_dials = 0

  def roster(self) -> set[int]:
    """Users whose profiles every live merged node must expose."""
    return {i for i in self.merged if i in self.alive}


class Checker:
  """Deadline-bounded state and path assertions against the live cluster."""

  def __init__(self, model: Model, seed: int, history: list[str]):
    self.model = model
    self.seed = seed
    self.history = history
    self.checkpoints_verified = 0
    self.no_wait_ops = 0
    self.skipped_state_checks = 0
    self.skipped_path_checks = 0
    self.skipped_isolating_cuts = 0
    self.unverifiable_paths = 0
    self.unverifiable_ops = 0

  def fail(self, reason: str) -> HarnessError:
    trace = "\n".join(f"  op[{index}] {entry}" for index, entry in enumerate(self.history))
    return HarnessError(
      f"FUZZ VIOLATION seed={self.seed}\nreason: {reason}\noperations:\n{trace}"
    )

  def wait_state(self, description: str, predicate, deadline_s: float):
    """Polls until `predicate()` holds; every false poll is a live
    state read. Timeout is a state-map violation."""
    deadline = time.monotonic() + deadline_s
    last = None
    while time.monotonic() < deadline:
      ok, last = predicate()
      if ok:
        return
      time.sleep(POLL)
    raise self.fail(f"state not converged within {deadline_s}s: {description} (last: {last})")

  def wait_path(
    self, node, since: float, needle, description: str,
    deadline_s: float = 30, also: str | tuple[str, ...] | None = None,
  ):
    """One of `node`'s logs (a single node id or a tuple of candidates)
    must contain `needle` (and `also` on the same line when given)
    within the deadline. Multi-node targets cover heals that may be
    performed by either endpoint of the broken edge. A needle tuple
    covers alternative legal paths (e.g. the leave's documented silent
    degradation beside the announcement)."""
    targets = tuple(node) if isinstance(node, (tuple, list)) else (node,)
    needles = (needle,) if isinstance(needle, str) else tuple(needle)
    deadline = time.monotonic() + deadline_s

    fields = (also,) if isinstance(also, str) else (also or ())

    def hit(text: str) -> bool:
      return any(
        all(field in line for field in fields)
        for line in path_lines(text, needles)
      )

    def hit_any() -> bool:
      return any(hit(podman_logs(target, since)) for target in targets)

    while time.monotonic() < deadline:
      if hit_any():
        return
      time.sleep(POLL)
    excerpt = "\n".join(
      line
      for target in targets
      for line in path_lines(podman_logs(target, since), needle)[-5:]
    )
    # A dead log stream cannot prove or disprove the event: on a
    # single-host mesh the container log pipeline occasionally kills one
    # stream mid-run while the process keeps working.
    # Keep checking the other obligations but withhold acceptance. The
    # emitting endpoint may be exactly the one with a stale stream.
    if any(log_stream_stale(target, since) for target in targets):
      self.unverifiable_paths += 1
      print(f"[fuzz] WARN path unverifiable on {targets} (log stream stale): {description}")
      return
    raise self.fail(
      f"path event missing on {targets}: {description}"
      + (f" (line must also contain {also!r})" if also else "")
      + f"\nlog tail:\n{excerpt}"
    )


def roster_of(node: int) -> tuple[bool, set[str]]:
  status, payload = http(node, "GET", "/identities")
  if status != 200 or payload is None:
    return False, set()
  users = {entry["user"] for entry in payload.get("identities", []) if entry.get("user")}
  return True, users


def sessions_of(node: int) -> tuple[bool, int]:
  status, payload = http(node, "GET", "/mesh-sessions")
  if status != 200 or payload is None:
    return False, -1
  return True, payload.get("sessions", -1)


def metadata_of(node: int) -> tuple[bool, dict]:
  status, payload = http(node, "GET", "/metadata")
  if status != 200 or payload is None:
    return False, {}
  return True, payload


def groups_of(node: int) -> tuple[bool, dict[str, set[str]]]:
  """The node's converged group view: name -> member set."""
  status, payload = http(node, "GET", "/groups")
  if status != 200 or payload is None:
    return False, {}
  groups = {
    entry["name"]: set(entry.get("members") or [])
    for entry in payload.get("groups", [])
    if entry.get("name")
  }
  return True, groups


def labels_of(node: int, user: str) -> tuple[bool, dict]:
  """The node's converged view of one member's capability labels."""
  status, payload = http(node, "GET", f"/labels/{user}")
  if status != 200 or payload is None:
    return False, {}
  return True, payload


def node_id_of(node: int, user: str) -> str | None:
  """Resolves a user's node id through the node's identity view."""
  status, payload = http(node, "GET", "/identities")
  if status != 200 or payload is None:
    return None
  for entry in payload.get("identities", []):
    if entry.get("user") == user:
      return entry.get("node_id")
  return None


# --------------------------------------------------------------------------
# Atomic operations. Each op mutates the model, executes, and returns the
# (since, needle, node) PATH expectations the checker asserts alongside
# the state convergence.
# --------------------------------------------------------------------------

def op_merge_chat(model: Model, rng: random.Random, node: int):
  """A live node merges through the bootstrap hub (c1)."""
  del rng
  bootstrap_host = f"{NAME_PREFIX}c1" if NAME_PREFIX else "c1"
  status, payload = http(
    node,
    "POST",
    "/merge-chat",
    {"bootstrap_http": f"{bootstrap_host}:8080", "bootstrap_wss": f"wss://{bootstrap_host}:9443"},
    timeout=30,
  )
  if status != 200 or not (payload or {}).get("merged"):
    raise HarnessError(f"merge endpoint failed: {status} {payload}")
  model.merged.add(node)
  peers = sorted(u for u in model.merged if u != node and u in model.alive)
  path = [
    (node, "member dial started", f"wss://{bootstrap_host}:9443", "the merge dial started"),
    (node, "member dial settled", (f"wss://{bootstrap_host}:9443", "connected=true"),
     "the merge dial connected"),
  ]
  # Every established member learns the newcomer through the descriptor
  # page plane: each peer must install the newcomer's descriptor, not
  # merely display its roster (the roster state check reads only one
  # node's view).
  newcomer = node_id_of(node, f"u{node}") or model.node_ids[node]
  # Match the newcomer on the same audit line, independent of quoting.
  path.extend(
    (peer, "member descriptor installed", newcomer,
     f"c{peer} installed the newcomer descriptor")
    for peer in peers
  )
  return None, path


def op_leave(model: Model, rng: random.Random, node: int):
  """The node leaves: identity replaced, old core metadata deleted."""
  status, payload = http(node, "POST", "/leave", timeout=30)
  if status != 200 or not (payload or {}).get("left"):
    raise HarnessError(f"leave endpoint failed: {status} {payload}")
  peers = [u for u in model.merged if u != node and u in model.alive]
  peer = rng.choice(peers) if peers else node
  model.alive.discard(node)
  model.merged.discard(node)
  model.left.add(node)
  model.labels.pop(node, None)
  model.label_revisions.pop(node, None)
  # The group roster is untouched by leave: the departed user's name
  # lingers in the resource label as evidence, exactly like their chat
  # identity resource.
  return None, [
    # The announcement plane has two documented outcomes and both prove
    # the journaled leave went through it: the announcement ran, or it
    # degraded to the silent leave because no live session could carry
    # the record (the tombstone lane still converges the record).
    (node, ("leave announcement starting", "leave announcement skipped"), None,
     "the leave went through the announcement plane"),
    (peer, "leave record persisted on peer", model.node_ids[node], "the leave record propagated to a peer"),
  ]


def link_http(method: str, node: int, path: str, body: dict | None = None) -> dict:
  status, payload = http(node, method, path, body, timeout=30)
  if status != 200 or not isinstance(payload, dict):
    raise HarnessError(f"c{node} {method} {path} failed: {status} {payload}")
  return payload


def op_disconnect(model: Model, rng: random.Random, node: int):
  """Cut a real WSS session. Only isolation requires a new route."""
  live = model.merged & model.alive
  if node not in live or len(live) < 2:
    return None
  ids = model.node_ids
  neighbors = link_http("GET", node, "/mesh-sessions")["peers"]
  candidates = [i for i in sorted(live - {node}) if ids[i] in neighbors]
  rng.shuffle(candidates)
  for peer in candidates:
    if ids[node] in link_http("GET", peer, "/mesh-sessions")["peers"]:
      break
  else:
    # No fault was injected: do not count this as an executed cut.
    return None
  # Use the same observations that prove the proxy was live and then
  # gone. A fast heal can precede even the first post-cut poll.
  samples = {node: [], peer: []}

  def observe(method, node, path, body=None):
    payload = link_http(method, node, path, body)
    if path == "/mesh-sessions":
      samples[node].append((time.time(), payload["sessions"]))
    return payload

  cut_at = cut_link(node, peer, ids, observe, prefix=f"{NAME_PREFIX}c", network=NETWORK,
                    sessions_path="/mesh-sessions")
  model.existing_edge_cuts += 1
  isolated = []
  for i, observations in samples.items():
    before = [count for stamp, count in observations if stamp <= cut_at]
    if before[-1] == 1 or any(count == 0 for stamp, count in observations if stamp > cut_at):
      isolated.append(i)
  if not isolated:
    return None, []  # The shared checkpoint still gates every live node.

  model.isolating_cuts += 1
  # Any autonomous dial plane can restore a route in either direction.
  # The operation log window would also include the proxy's own /connect.
  def dialed(source, target):
    logs = podman_logs(source, cut_at)
    return any(
      ids[target] in line and "connected=true" in line
      for line in path_lines(logs, "member dial settled")
    )

  def recovered():
    for i in isolated:
      mesh = link_http("GET", i, "/mesh-sessions")
      if mesh["sessions"] < 1:
        return False, f"c{i} remains isolated"
      for other in live - {i}:
        if ids[other] not in mesh["peers"]:
          continue
        if ids[i] not in link_http("GET", other, "/mesh-sessions")["peers"]:
          continue
        if dialed(i, other) or dialed(other, i):
          break
      else:
        return False, f"c{i} lacks a successful post-cut dial for its live peers {mesh['peers']}"
    model.cuts_with_verified_post_cut_dials += 1
    return True, f"recovered: {isolated}"

  return ("isolated nodes regained an authenticated route after the cut", recovered), []


def op_dm(model: Model, rng: random.Random, node: int):
  """One direct message between two live merged users."""
  peers = sorted(u for u in model.merged if u != node and u in model.alive)
  if not peers:
    return None
  to = f"u{rng.choice(peers)}"
  body = f"fuzz-{rng.randrange(1 << 30)}"
  # The sender resolves the target through its LOCAL identity view; the
  # user resource may still be converging there right after a merge.
  # A 404 is a convergence gap, not a model violation: wait it out.
  deadline = time.monotonic() + 30
  while True:
    status, payload = http(node, "POST", "/dm", {"to": to, "body": body})
    if status == 200:
      break
    if status != 404 or time.monotonic() > deadline:
      _, roster = roster_of(node)
      hub_roster = roster_of(1)[1]
      diagnostics = []
      for peer in sorted({node, 1}):
        logs = subprocess.run(
          [ENGINE, "logs", f"{NAME_PREFIX}c{peer}"], capture_output=True, text=True, check=False
        )
        lines = [
          line for line in (logs.stdout + logs.stderr).splitlines()
          if "resource" in line or "watermark" in line or "warn" in line.lower()
        ]
        diagnostics.append(
          f"--- c{peer} resource/warn tail ---\n" + "\n".join(lines[-40:])
        )
      raise HarnessError(
        f"dm endpoint failed: {status} {payload} target={to} "
        f"sender-roster={sorted(roster)} hub-roster={sorted(hub_roster)}\n"
        + "\n".join(diagnostics)
      )
    time.sleep(POLL)
  # Sent or pending: both are legal immediate outcomes; a pending dm
  # queues in the outbox and flushes when the route heals.
  if payload.get("state") not in ("sent", "pending"):
    raise HarnessError(f"dm outcome must be sent or pending: {payload}")
  return None, []


def group_roster_matches(model: Model):
  """State predicate factory: every live merged node's group view must
  show g-fuzz with exactly the model's roster (resource replication is
  cluster-wide, so non-member nodes still list the group)."""
  expected = {f"u{i}" for i in model.group_members}

  def check():
    for node in sorted(model.alive & model.merged):
      ok, groups = groups_of(node)
      if not ok:
        return False, f"c{node} group view unreachable"
      got = groups.get("g-fuzz")
      if got != expected:
        return False, f"c{node} g-fuzz={sorted(got or set())} want {sorted(expected)}"
    return True, f"g-fuzz roster={sorted(expected)} everywhere"

  return "g-fuzz roster converged on every live merged node", check


def op_join_group(model: Model, rng: random.Random, node: int):
  """One live merged user joins g-fuzz: a CAS read-modify-write over
  the member roster that must converge to every live merged node."""
  del rng
  status, payload = http(node, "POST", "/groups/g-fuzz/join")
  if status == 404:
    # Known group, not yet converged locally (fresh restart): wait for
    # the local view, then retry once.
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
      ok, groups = groups_of(node)
      if ok and "g-fuzz" in groups:
        break
      time.sleep(POLL)
    status, payload = http(node, "POST", "/groups/g-fuzz/join")
  if status != 200 or not (payload or {}).get("joined"):
    raise HarnessError(f"group join failed: {status} {payload}")
  # `already` (a committed join whose ack the harness missed) still
  # means the roster carries this user: the model must match.
  model.group_members.add(node)
  return None, []


def op_group_message(model: Model, rng: random.Random, node: int):
  """One group message from a live merged user; the group is created on
  first use so the group plane always carries real traffic."""
  body = f"fuzz-{rng.randrange(1 << 30)}"
  status, payload = http(node, "POST", "/groups/g-fuzz/send", {"body": body})
  created_now = False
  if status == 404:
    if model.group_exists:
      # The model says the group exists cluster-wide; a local 404 is a
      # convergence gap. Re-creating here would overwrite the roster
      # through an unconditional put; wait for convergence.
      deadline = time.monotonic() + 30
      while time.monotonic() < deadline:
        ok, groups = groups_of(node)
        if ok and "g-fuzz" in groups:
          break
        time.sleep(POLL)
      else:
        raise HarnessError("g-fuzz missing on a live merged node though the model has it")
      status, payload = http(node, "POST", "/groups/g-fuzz/send", {"body": body})
    else:
      created, group = http(node, "POST", "/groups", {"name": "g-fuzz"})
      if created != 200 or not (group or {}).get("created"):
        raise HarnessError(f"create group failed: {created} {group}")
      created_now = True
      status, payload = http(node, "POST", "/groups/g-fuzz/send", {"body": body})
  if status != 200 or payload is None:
    raise HarnessError(f"group send endpoint failed: {status}")
  if created_now:
    model.group_exists = True
    model.group_members.add(node)
  return None, []


def label_converged(model: Model, node: int, key_name: str, value: str, revision: int):
  """State predicate factory: the label written on `node` must read back
  with the same value on every live merged peer (descriptor page
  convergence), each at least the written revision."""
  user = f"u{node}"
  readers = sorted(u for u in model.alive & model.merged if u != node)

  def check():
    for peer in readers:
      ok, payload = labels_of(peer, user)
      if not ok:
        return False, f"c{peer} label view for {user} unreachable"
      got = None
      for full_key, full_value in payload.get("labels", {}).items():
        if full_key.endswith(f"/{key_name}"):
          got = full_value
      if got != value:
        return False, f"c{peer} {key_name}={got!r} want {value!r}"
      if payload.get("revision", 0) < revision:
        return False, f"c{peer} revision {payload.get('revision')} < {revision}"
    return True, f"{key_name}={value} converged on {readers}"

  return f"label {key_name}={value} converged on every live merged peer", check


def op_label(model: Model, rng: random.Random, node: int):
  """The node labels itself: conditional owner-metadata update, then
  descriptor convergence carries the label to the cluster."""
  ok, payload = metadata_of(node)
  if not ok:
    raise HarnessError(f"c{node} metadata unreadable before label write")
  key = f"fuzz-{rng.randrange(1 << 16)}"
  value = f"v{rng.randrange(1 << 30)}"
  revision = payload.get("revision", 0)
  body = {
    "set_labels": {key: value},
    "expected_revision": revision,
  }
  deadline = time.monotonic() + 20
  while True:
    status, payload = http(node, "POST", "/metadata", body)
    if status == 200:
      break
    # A raced update conflicts; re-read the revision and retry within
    # the deadline: a stale-revision refusal must never strand the op.
    if status != 409 or time.monotonic() > deadline:
      raise HarnessError(f"label update failed: {status} {payload}")
    _, fresh = metadata_of(node)
    body["expected_revision"] = fresh.get("revision", revision)
    time.sleep(POLL)
  landed_revision = (payload or {}).get("revision", revision)
  model.labels.setdefault(node, {})[key] = value
  model.label_revisions[node] = landed_revision
  if node not in model.merged:
    # A standalone node's descriptor is outside the membership plane:
    # the update is local-only by design.
    return None, []
  state_check = label_converged(model, node, key, value, landed_revision)
  # Path: every live merged peer must install the higher-revision
  # descriptor: labels travel only through the page plane.
  updater = node_id_of(node, f"u{node}") or model.node_ids[node]
  # Bare-id match: see the merge-chat note on tracing field formatting.
  path = [
    (peer, "member descriptor installed", updater,
     f"c{peer} installed the relabeled descriptor of c{node}")
    for peer in sorted(u for u in model.alive & model.merged if u != node)
  ]
  return state_check, path


def label_removed(model: Model, node: int, key_name: str, revision: int):
  """State predicate factory: the removed label must read back absent on
  every live merged peer, each reader at least the removal revision."""
  user = f"u{node}"
  readers = sorted(u for u in model.alive & model.merged if u != node)

  def check():
    for peer in readers:
      ok, payload = labels_of(peer, user)
      if not ok:
        return False, f"c{peer} label view for {user} unreachable"
      for full_key, full_value in payload.get("labels", {}).items():
        if full_key.endswith(f"/{key_name}"):
          return False, f"c{peer} still has {key_name}={full_value!r}"
      if payload.get("revision", 0) < revision:
        return False, f"c{peer} revision {payload.get('revision')} < {revision}"
    return True, f"{key_name} absent on {readers}"

  return f"label {key_name} removal converged on every live merged peer", check


def op_label_remove(model: Model, rng: random.Random, node: int):
  """The node removes one of its own labels: the conditional update
  without the set. Absence is metadata too: the descriptor page plane
  must converge the removal."""
  key_name = rng.choice(sorted(model.labels[node]))
  ok, payload = metadata_of(node)
  if not ok:
    raise HarnessError(f"c{node} metadata unreadable before label removal")
  revision = payload.get("revision", 0)
  body = {"remove_labels": [key_name], "set_labels": {}, "expected_revision": revision}
  deadline = time.monotonic() + 20
  while True:
    status, payload = http(node, "POST", "/metadata", body)
    if status == 200:
      break
    # A raced update conflicts; re-read the revision and retry within
    # the deadline: same contract as op_label.
    if status != 409 or time.monotonic() > deadline:
      raise HarnessError(f"label removal failed: {status} {payload}")
    _, fresh = metadata_of(node)
    body["expected_revision"] = fresh.get("revision", revision)
    time.sleep(POLL)
  landed_revision = (payload or {}).get("revision", revision)
  del model.labels[node][key_name]
  model.label_revisions[node] = landed_revision
  if node not in model.merged:
    # A standalone node's descriptor is outside the membership plane.
    return None, []
  return label_removed(model, node, key_name, landed_revision), []


def op_restart(model: Model, rng: random.Random, node: int):
  """SIGKILL-style container restart: sessions drop cluster-wide, the
  store persists, the node heals back in through its persisted identity."""
  del rng
  name = f"{NAME_PREFIX}c{node}"
  subprocess.run([ENGINE, "kill", name], capture_output=True, check=True)
  running = subprocess.check_output([ENGINE, "inspect", "-f", "{{.State.Running}}", name], text=True)
  if running.strip() != "false":
    raise HarnessError(f"c{node} did not stop")
  model.alive.discard(node)
  return None, []


def op_start(model: Model, rng: random.Random, node: int):
  """Starts a stopped container; the node rejoins through persisted state.
  Membership is unchanged: a killed member auto-rejoins via recovery, a
  never-merged node stays standalone."""
  subprocess.run([ENGINE, "start", f"{NAME_PREFIX}c{node}"], capture_output=True, check=True)
  # Even a no-wait run needs a live control plane, not a completed heal.
  deadline = time.monotonic() + 30
  while not sessions_of(node)[0]:
    if time.monotonic() >= deadline:
      raise HarnessError(f"c{node} failed to start its HTTP server")
    time.sleep(POLL)
  model.alive.add(node)
  model.labels.setdefault(node, {})
  return None, []


def op_flush(model: Model, rng: random.Random, node: int):
  """A successful flush reports admitted and still-pending counts."""
  del rng, model
  status, payload = http(node, "POST", "/flush")
  if status != 200 or not all(type((payload or {}).get(key)) is int and payload[key] >= 0
                              for key in ("delivered", "still_pending")):
    raise HarnessError(f"flush endpoint failed: {status} {payload}")
  return None, []


def op_rotate_credential(model: Model, rng: random.Random, node: int):
  """Rotates the bootstrap hub's merge credential generation: the retired
  generation stops admitting immediately, an in-flight merge re-fetches
  its token on retry, and every later merge issues from the new
  generation. No model change: membership is untouched by an
  issuer-side rotation. The assertion is that rotation never strands
  the merge plane. The issuer is the bootstrap hub c1, which never
  carries fuzzed ops itself, so the precondition reads the model and
  the mutator drives c1 regardless of the picked node."""
  del rng, node
  status, payload = http(1, "POST", "/rotate-token", timeout=30)
  if status != 200 or not (payload or {}).get("rotated"):
    raise HarnessError(f"rotate endpoint failed: {status} {payload}")
  status, token = http(1, "GET", "/merge-token")
  if status != 200 or not (token or {}).get("credential"):
    raise HarnessError(f"post-rotation issue failed: {status} {token}")
  return None, []


# Every generator: (name, precondition(model, node), mutator(model, rng,
# node) -> (state_check | None, path expectations)). Preconditions keep
# operations legal (no messaging from a dead node); the state map covers
# the post-conditions.
OPERATIONS = [
  ("merge-chat", lambda m, node: node in m.alive and node not in m.merged and node not in m.left, op_merge_chat),
  ("leave", lambda m, node: node in m.merged and node in m.alive and len(m.merged) > 3, op_leave),
  ("disconnect", lambda m, node: node in m.merged and node in m.alive and node not in m.left, op_disconnect),
  ("dm", lambda m, node: node in m.merged and node in m.alive and node not in m.left, op_dm),
  ("group-message", lambda m, node: node in m.merged and node in m.alive and node not in m.left, op_group_message),
  ("join-group", lambda m, node: node in m.merged and node in m.alive and node not in m.left
   and m.group_exists and node not in m.group_members and len(m.group_members) < 16, op_join_group),
  ("label", lambda m, node: node in m.alive and node not in m.left, op_label),
  ("label-remove", lambda m, node: node in m.alive and node not in m.left
   and bool(m.labels.get(node)), op_label_remove),
  ("rotate-credential", lambda m, node: 1 in m.alive and 1 in m.merged,
   op_rotate_credential),
  ("restart", lambda m, node: node in m.alive and node not in m.left, op_restart),
  ("start", lambda m, node: node not in m.alive and node not in m.left, op_start),
  ("flush", lambda m, node: node in m.alive and node not in m.left, op_flush),
]


def check_cluster(checker: Checker, model: Model, *, all_rosters: bool = False):
  """Keep the per-operation roster probe; settle every live view at the end."""
  live = sorted(model.roster())

  def state_ok():
    if not live:
      return False, "no live merged node to check"
    expected_users = {f"u{i}" for i in live}
    # Departed identities may linger as evidence or be gone entirely.
    for node in live if all_rosters else live[:1]:
      ok, users = roster_of(node)
      if not ok:
        return False, f"c{node} roster unreachable"
      if not expected_users.issubset(users):
        return False, f"c{node} roster {sorted(users)} lacks {sorted(expected_users - users)}"
    # A live merged node holds a session only when a second live merged
    # member exists: a lone hub with nobody merged yet legitimately has
    # zero sessions.
    connected_required = len(model.merged & model.alive) >= 2
    for node in live:
      ok, sessions = sessions_of(node)
      if not ok:
        return False, f"c{node} unreachable"
      if connected_required and sessions < 1:
        return False, f"c{node} has {sessions} sessions"
    return True, f"live users={sorted(expected_users)}"

  checker.wait_state("cluster state matches the model", state_ok, deadline_s=60)
  # A restarted node may have a session but still hold a stale group
  # revision. Check the full model after every checked operation, not
  # just a join. No-wait operations can still race local roster updates.
  if model.group_exists:
    description, predicate = group_roster_matches(model)
    checker.wait_state(description, predicate, deadline_s=60)


def final_labels_match(model: Model):
  """Only current fuzz labels, including removals, on still-live owners.
  Standalone owners have no peer visibility obligation."""
  for owner, revision in model.label_revisions.items():
    if owner not in model.alive:
      continue
    readers = model.roster() if owner in model.merged else {owner}
    for node in sorted(readers):
      ok, view = metadata_of(owner) if node == owner else labels_of(node, f"u{owner}")
      if not ok or view.get("revision", 0) < revision:
        return False, f"c{node} lacks c{owner} metadata at revision >= {revision}"
      got = {
        key.rsplit("/", 1)[-1]: value for key, value in view.get("labels", {}).items()
        if "/fuzz-" in key
      }
      if got != model.labels[owner]:
        return False, f"c{node} sees c{owner} labels {got}, want {model.labels[owner]}"
  return True, "current fuzz labels converged"


def checkpoint(checker: Checker, model: Model, state_check, path_expectations: list, since: float):
  """Check state and the operation's own path. Preserve the operation's
  start window through state polling and all peers' audit checks."""
  check_cluster(checker, model)
  if state_check is not None:
    description, predicate = state_check
    checker.wait_state(description, predicate, deadline_s=60)
  missing_before = checker.unverifiable_paths
  for node, needle, also, description in path_expectations:
    checker.wait_path(node, since, needle, description, deadline_s=30, also=also)
  if checker.unverifiable_paths == missing_before:
    checker.checkpoints_verified += 1
  else:
    checker.unverifiable_ops += 1


def pick_operation(model: Model, rng: random.Random, node: int):
  """One legal random operation by name-weighted selection."""
  legal = [(name, mutator) for name, precondition, mutator in OPERATIONS if precondition(model, node)]
  if not legal:
    return None, None
  return rng.choice(legal)


def main() -> None:
  parser = argparse.ArgumentParser(description=__doc__)
  parser.add_argument("--seed", type=int, default=1)
  parser.add_argument("--ops", type=int, default=40, help="operation count")
  parser.add_argument("--node-start", type=int, default=2, help="first fuzzed node")
  parser.add_argument(
    "--no-wait-prob", type=float, default=0.0,
    help="exploration only: probability of skipping an operation checkpoint; "
    "later state checks do not verify skipped operations",
  )
  parser.add_argument(
    "--graph-seed", type=int, default=None,
    help="with --extra-edges: pre-shape a seeded random connected graph "
    "(shuffled backbone + extra edges dialed via /connect) under the "
    "merge star, so the operation matrix runs over chaotic multi-hop "
    "paths instead of a pure star",
  )
  parser.add_argument(
    "--extra-edges", type=int, default=0,
    help="number of extra random edges dialed on top of the backbone "
    "(requires --graph-seed)",
  )
  args = parser.parse_args()
  if args.ops <= 0:
    parser.error("--ops must be positive")
  if not 0 <= args.no_wait_prob <= 1:
    parser.error("--no-wait-prob must be between 0 and 1")

  rng = random.Random(args.seed)
  model = Model(N)
  checker = Checker(model, args.seed, history=[])

  # Freshness preflight: the model assumes a fresh cluster (only the
  # hub, nothing merged). A dirty cluster from a previous run would
  # violate the model immediately, so fail fast with the remedy.
  # With a pre-shaped graph the configured edges are the harness's own
  # doings, so the sessions check is skipped but liveness stays checked.
  for node in range(1, N + 1):
    status, payload = http(node, "GET", "/whoami")
    if status != 200 or not (payload or {}).get("node_id"):
      print(f"[fuzz] c{node} is not responding; run ./down.sh && FUZZ=1 ./up.sh first")
      sys.exit(1)
    model.node_ids[node] = payload["node_id"]
  if args.graph_seed is None:
    for node in range(args.node_start, N + 1):
      ok, sessions = sessions_of(node)
      if ok and sessions != 0:
        print(
          f"[fuzz] c{node} already holds {sessions} sessions; "
          "the cluster is not fresh — run ./down.sh && FUZZ=1 ./up.sh first"
        )
        sys.exit(1)

  # The topology shape: every node first merges through the bootstrap hub
  # (so trust bindings propagate cluster-wide), then a seeded random set
  # of extra edges is dialed via /connect on top of the star, and the
  # operation matrix then runs over chaotic multi-hop paths. Merge ops
  # no-op afterwards (everything is merged); the merge-timing races stay
  # covered by the pure-star lanes.
  if args.graph_seed is not None:
    graph_rng = random.Random(args.graph_seed)
    ids = model.node_ids
    hosts = {node: f"{NAME_PREFIX}c{node}" for node in ids}
    bootstrap_host = hosts[1]
    wave_started = time.monotonic()
    for node in range(2, N + 1):
      # Wave pacing: after every MERGE_WAVE merges, wait out the rest of
      # the hub's limiter window before starting the next wave.
      if (node - 2) > 0 and (node - 2) % MERGE_WAVE == 0:
        wait = MERGE_WINDOW_S - (time.monotonic() - wave_started)
        if wait > 0:
          print(f"[fuzz] pre-merge wave pause: {wait:.0f}s under the merge window")
          time.sleep(wait)
        wave_started = time.monotonic()
      deadline = time.monotonic() + 60
      merged = False
      while time.monotonic() < deadline and not merged:
        status, payload = http(
          node, "POST", "/merge-chat",
          {"bootstrap_http": f"{bootstrap_host}:8080",
           "bootstrap_wss": f"wss://{bootstrap_host}:9443"},
          timeout=30,
        )
        merged = status == 200 and (payload or {}).get("merged")
        if not merged:
          time.sleep(0.5)
      if not merged:
        raise HarnessError(f"c{node} pre-merge never settled")
    model.merged.update(u for u in model.alive)
    perm = list(range(1, N + 1))
    graph_rng.shuffle(perm)
    edges = set()
    for a, b in zip(perm, perm[1:]):
      edges.add((min(a, b), max(a, b)))
    extra = max(1, args.extra_edges)
    while extra > 0:
      a, b = graph_rng.sample(range(1, N + 1), 2)
      e = (min(a, b), max(a, b))
      if e not in edges:
        edges.add(e)
        extra -= 1
    dialed = 0
    skipped = []
    for a, b in sorted(edges):
      deadline = time.monotonic() + 180
      dialed_ok = False
      while time.monotonic() < deadline and not dialed_ok:
        status, payload = http(
          a, "POST", "/connect",
          {"endpoint": f"wss://{hosts[b]}:9443", "node_id": ids[b]},
          timeout=30,
        )
        if status == 200 and (payload or {}).get("connected"):
          dialed_ok = True
          dialed += 1
        time.sleep(1.0)
      if not dialed_ok:
        skipped.append(f"{a}->{b}")
    if skipped:
      print(f"[fuzz] graph edges skipped after 180s (auth not converged): {skipped}")
    print(
      f"[fuzz] pre-shaped random graph: seed={args.graph_seed} "
      f"edges={len(edges)} dialed={dialed}"
    )

  mode = "exploration" if args.no_wait_prob else "acceptance"
  print(f"[fuzz] mode={mode} seed={args.seed} ops={args.ops} nodes={N}")
  final_state = "not_verified"
  try:
    run_operations(args, rng, checker)
    # No replay: previous membership, cut-time routes and audit events
    # cannot be reconstructed from a later snapshot.
    check_cluster(checker, model, all_rosters=True)
    checker.wait_state("final fuzz labels", lambda: final_labels_match(model), deadline_s=60)
    final_state = "verified"
  except HarnessError as violation:
    print(violation)
    sys.exit(1)
  finally:
    unverified_cuts = model.isolating_cuts - model.cuts_with_verified_post_cut_dials
    print(f"[fuzz] mode={mode} checkpoints_verified={checker.checkpoints_verified} "
          f"no_wait_ops={checker.no_wait_ops} skipped_state_checks={checker.skipped_state_checks} "
          f"skipped_path_checks={checker.skipped_path_checks} "
          f"unverifiable_ops={checker.unverifiable_ops} "
          f"unverifiable_paths={checker.unverifiable_paths} final_state={final_state}")
    print(f"[fuzz] existing_edge_cuts={model.existing_edge_cuts} "
          f"isolating_cuts={model.isolating_cuts} "
          f"cuts_with_verified_post_cut_dials={model.cuts_with_verified_post_cut_dials} "
          f"unverified_isolating_cuts={unverified_cuts} "
          f"skipped_isolating_cuts={checker.skipped_isolating_cuts}")

  if checker.unverifiable_paths or checker.checkpoints_verified + checker.no_wait_ops != args.ops:
    sys.exit("[fuzz] incomplete checkpoint evidence")
  if unverified_cuts != checker.skipped_isolating_cuts:
    sys.exit("[fuzz] missing post-cut dial evidence")
  if args.no_wait_prob:
    print("[fuzz] exploration only; not an acceptance run. Skipped checkpoints remain unchecked.")
  else:
    print(f"[fuzz] seed={args.seed}: {args.ops} operations, zero violations")


def run_operations(args, rng: random.Random, checker: Checker):
  model = checker.model
  history = checker.history
  step = 0
  executed = 0
  idle = 0
  while executed < args.ops:
    step += 1
    node = rng.randint(args.node_start, N)
    name, mutator = pick_operation(model, rng, node)
    started = time.time()
    previous_isolations = model.isolating_cuts
    result = None
    if name is not None:
      history.append(f"{name} c{node}")
      print(f"[op {step:04d}] {name} c{node}", flush=True)
      result = mutator(model, rng, node)
    if result is None:
      # Sampling an absent edge or an unavailable recipient did no work.
      if name is not None:
        history[-1] += " [not executed]"
      idle += 1
      if idle > 200:
        raise HarnessError(f"operation pool exhausted after {idle} idle steps")
      continue
    idle = 0
    executed += 1
    state_check, path_expectations = result
    if rng.random() < args.no_wait_prob:
      checker.no_wait_ops += 1
      checker.skipped_isolating_cuts += model.isolating_cuts - previous_isolations
      checker.skipped_state_checks += int(state_check is not None)
      checker.skipped_path_checks += len(path_expectations)
      history[-1] += " [no-wait]"
      print(f"[unchecked {step:04d}] {name} c{node} no-wait: shared checkpoint skipped, "
            f"op_state={int(state_check is not None)} paths={len(path_expectations)}")
    else:
      checkpoint(checker, model, state_check, path_expectations, started)
    history[-1] += f" ({time.time() - started:.1f}s)"
    print(f"[done {step:04d}] {name} c{node} {time.time() - started:.1f}s", flush=True)


if __name__ == "__main__":
  main()
