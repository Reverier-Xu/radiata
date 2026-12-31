# Chat with radiata

This example runs five chat nodes. They share the user directory, group membership, and announcements as radiata resources. Direct messages, group messages, and read receipts travel as streams. Each node keeps its own inbox and outbox.

## Run locally

Run these commands from `examples/chat/` with Bash, Podman, curl, and Python 3.10 or newer. For Docker, first run `export CONTAINER_ENGINE=docker`. Keep the example HTTP ports on a trusted test network: the API can issue join credentials.

```sh
./up.sh
curl http://127.0.0.1:19081/whoami
python3 test_chat.py
python3 test_boundary.py
./down.sh
```

`up.sh` starts users `u1` through `u5` on HTTP ports `19081`–`19085`. `test_chat.py` joins the nodes and exercises messaging, groups, and recovery. Run `test_boundary.py` on that same cluster. For the full suite, including task scenarios and two seeded fuzz runs, use `./run_acceptance.sh` instead.

The link-failure tests use the container CLI to run a temporary `socat` proxy from the chat image. They dial through it with `POST /connect`, stop the proxy, and verify that the WSS session disappeared on both nodes. The read-only `GET /mesh-sessions` response includes `links`, keyed by peer node ID, with each session's `id` and `endpoint`. A replacement session can appear before the next poll.

## Follow a message

1. `POST /dm` records a message in the sender's outbox. `sent` means the peer accepted the stream, not that it saved the message.
2. If the recipient is unreachable, the message stays `pending`. `POST /flush` retries it with the same message ID so the recipient can discard duplicates.
3. `GET /messages` or `POST /read` marks a message as seen and triggers a read receipt. Delivery alone does not.
4. If the author is offline, call `POST /flush` on the reader after the author reconnects. The receipt keeps its own local outbox `msg_id`, but sends `original_msg_id` as the wire message ID to the saved author node, not the last relay. Older pending receipts without `original_msg_id` stay in the outbox and count toward `still_pending`: the reader cannot safely infer which message to mark as read.

See [the HTTP handlers](src/http.rs), [chat protocol](src/chat.rs), and [local store](src/store.rs). For an example of a custom transport, see [the Unix socket provider](src/unix_transport.rs). Both the built-in `tcp://` and the example's `unix://` transports carry plaintext; use `tls://` or `wss://` for encrypted connections.
