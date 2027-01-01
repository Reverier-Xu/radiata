# A radiata cluster

This example starts nine nodes and exposes cluster operations over HTTP. The test harness merges nodes through a bootstrap member, builds a ring with extra links, and exercises routing and recovery.

## Run locally

Run these commands from `examples/cluster/` with Bash, Podman, curl, and Python 3.10 or newer. Keep the example HTTP ports on a trusted test network: the API can issue credentials and change cluster membership.

```sh
FIXED_TOPOLOGY=1 ./up.sh
curl http://127.0.0.1:18081/status
python3 test_cluster.py
./down.sh
```

The nodes expose HTTP ports `18081`–`18089`. `up.sh` starts the processes; the Python tests drive the merges. See [node setup](src/main.rs) and [the HTTP handlers](src/http.rs) for the radiata calls behind each operation.

`FIXED_TOPOLOGY=1` sets `DEGREE_SCHEDULE` to a non-firing schedule for this exact-graph test. Automatic recovery remains active. Other scenarios use the default degree schedule.

`GET /status` exposes read-only `links` keyed by peer node ID, each with a local session `id` and `endpoint`. The tests use a temporary `socat` relay to cut selected WSS links without changing membership. `test_cluster.py` sends only n3, n5, n6 and n8 through the relay during concurrent merges, then verifies each node's four ring and chord neighbors after closing it.

`POST /stream-probe` and `POST /packets/routed` report `admission_ack_us`: the sender's elapsed time until the destination admits the stream. The destination's `GET /status` counts `probe_streams_consumed` once per stream after a clean end, regardless of chunk count. Interrupted bodies do not count. The probe discards the bytes; neither observation is an application receipt or proof of storage.

## Membership changes

Every admitted member can sign a leave for another member. The host must keep all members trusted, restrict access to these HTTP endpoints, and decide when it is safe to issue a checkpoint.

`POST /merge` on the initiating node takes `{"bootstrap_http":"n1:8080","bootstrap_wss":"wss://n1:9443"}`. It fetches the bootstrap's current credential from `GET /merge-token` without rotating it, so distinct nodes can merge concurrently. Each request submits one merge task; the task manager retries transient dial failures. For `/merge` and `/connect`, HTTP 403 with JSON `kind` of `NotTrusted` or `AuthenticationFailed` indicates a local trust refusal or a failed authentication handshake, respectively. HTTP 502 can indicate a network failure and does not prove exclusion.

`GET /status` lists current members in `member_statuses` and `member_metadata`. Both `reachable` and `unreachable` count as members: the value describes whether the observer currently sees a path. Absence is not evidence of a leave. Check the identity's `has_leave` flag in `GET /trust` for a retained leave record. Follow `next` with `?cursor=<hex>` until it is null.

`POST /merge` does not issue a cleanup checkpoint. As metadata sync proceeds, the greatest existing checkpoint timestamp on either side applies to both histories, regardless of which node initiated the merge. If neither side has a checkpoint, there is no watermark. Before merging, ensure each cluster has converged on all departures at or below the winning watermark and retire stale replicas. Otherwise a returning replica can restore a removed member.

- `POST /leave` acknowledges irreversible local identity replacement and deletion of the old identity's core metadata. The node shuts down; restart it to merge with the replacement identity.
- `POST /remove` with `{"node_id":"<peer ID>"}` signs the same leave for a peer. It neither shuts down the peer nor erases its data. As the record spreads, the peer disappears from `GET /status` membership while `GET /trust` lists its verification key with `has_leave: true`. The peer cannot reconnect while the leave is retained.
- `POST /cleanup-checkpoint` advances the collection watermark. Issue it only after all remaining nodes are online, have converged, and their clocks agree within one second. The issuer needs a session to each of them. The response confirms the watermark, not collection. Each node automatically forgets covered leaves, descriptors and bindings.
- To readmit the same identity after collection, send `POST /rotate-merge-token` with no body to the bootstrap, then `POST /merge` to the removed node with the bootstrap addresses above. The original admission under the same credential generation cannot reactivate that identity. Rotation retires the previous generation for all nodes; do not rotate for each ordinary merge.

## Other scenarios

Start a fresh cluster for each suite and run `./down.sh` afterwards.

| Start | Run | What it covers |
| --- | --- | --- |
| `./up.sh` | `python3 test_governance.py` | Resource queries, conditional resource removal, member removal, checkpoint collection, and readmission |
| `./up.sh` | `python3 test_lifecycle.py` | A single n4 → n5 merge between two existing clusters, identity replacement, and recovery from partitions and single-link loss |
| `SLO=1 ./up.sh` | `python3 test_slo.py` | Merge, packet admission, and metadata convergence times |

## Reading the cluster SLO report

Use a fresh `SLO=1 ./up.sh` and run `python3 test_slo.py` once. The harness removes the previous `slo-report.json` before setup. A checked-in or older report without remote observations and an audit result is not convergence evidence. Setup (including label warm-up) and admission pacing are untimed. All 5 runs × 5 strata × 5 samples must succeed, each within **10,000 ms** on a monotonic clock. The report retains wall-clock endpoints and failed attempts. Summary percentiles use successful attempts only; they do not decide PASS.

- Admission measures a repeat merge through n1. Direct and routed packets measure the HTTP round trip to stream admission, including the sender's `admission_ack_us` in the response. Routed samples also check the selected destination is n9. Neither ACK proves a particular route, clean EOF, or application consumption. The aggregate `probe_streams_consumed` counter cannot identify a particular sample.
- Node metadata measures one n5 `POST /metadata` through observation on **all eight other nodes**. `GET /status` returns `member_metadata` keyed by node ID from the same member page as `member_statuses`. Each observer must list the writer as a member and show its exact returned `revision` and the fresh `example.org/labels/slo` value; a newer revision is not a substitute.
- Resource metadata measures one accepted, winning n6 `PUT` through matching `GET /resources/{name}` on **all eight other nodes**. The name, type, unique URI, custom labels and full live version (`timestamp_millis`, `writer`, `digest`, `removal`) must match. A 404 means not yet visible. The client submits each write once. Server-side conflict retries and all observation polls count against the same budget. `node_ids` maps port indices to identities. `observations` records each peer's first match or last observed value, `pending` lists unconfirmed peers, and `slowest_observation_ms` measures the last match from sample start, including polling overhead. These reads do not prove simultaneous visibility or durability after restart.

`SLO=1` enables `audit` and tails nine logs into `.run/logs/`. Before reporting PASS, the harness requires fresh data in every log and all three audit events somewhere in the newly appended lines, **including setup**: `member descriptor installed`, `resource pass settled`, `member dial started`. The report lists matching files. These are suite-level path checks only: a dial start is not a completed dial or journal resolution, and no log event replaces a sample's HTTP evidence. Missing audit evidence or a failed sample yields a failed report and nonzero exit.

Run `python3 test_slo_harness.py` for controlled checks of the decision logic without any containers. These tests do not measure cluster performance.
