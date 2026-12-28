# A radiata cluster

This example starts nine nodes and exposes cluster operations over HTTP. The test harness joins nodes through a bootstrap member, builds a ring with extra links, and exercises routing and recovery.

## Run locally

Run these commands from `examples/cluster/` with Bash, Podman, curl, and Python 3.10 or newer. Keep the example HTTP ports on a trusted test network: the API can issue credentials and change cluster membership.

```sh
./up.sh
curl http://127.0.0.1:18081/status
python3 test_cluster.py
./down.sh
```

The nodes expose HTTP ports `18081`–`18089`. `up.sh` starts the processes; the Python tests drive the joins. See [node setup](src/main.rs) and [the HTTP handlers](src/http.rs) for the radiata calls behind each operation.

`POST /stream-probe` and `POST /packets/routed` report `admission_ack_us`: the sender's elapsed time until the destination admits the stream. The destination's `GET /status` counts `probe_streams_consumed` once per stream after a clean end, regardless of chunk count. Interrupted bodies do not count. The probe discards the bytes; neither observation is an application receipt or proof of storage.

## Other scenarios

Start a fresh cluster for each suite and run `./down.sh` afterwards.

| Start | Run | What it covers |
| --- | --- | --- |
| `./up.sh` | `python3 test_governance.py` | Resource queries, conditional removal, revocation, and cleanup |
| `./up.sh` | `python3 test_lifecycle.py` | Joining two clusters, leaving, rejoining, and recovering from partitions |
| `SLO=1 ./up.sh` | `python3 test_slo.py` | Join, packet admission, and metadata convergence times |

`SLO=1` enables the `audit` feature and captures node logs under `.run/logs/`. The timing suite checks those logs alongside elapsed times and writes `slo-report.json`.
