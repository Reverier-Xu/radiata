# Chat with radiata

This example runs five chat nodes. They share the user directory, group membership, and announcements as radiata resources. Direct messages, group messages, and read receipts travel as streams. Each node keeps its own inbox and outbox.

## Run locally

Run these commands from `examples/chat/` with Bash, Podman, curl, and Python 3.10 or newer. For Docker, first run `export CONTAINER_ENGINE=docker`. Keep the example HTTP ports on a trusted test network: the API can issue merge credentials.

```sh
./up.sh
curl http://127.0.0.1:19081/whoami
python3 test_chat.py
python3 test_boundary.py
./down.sh
```

`up.sh` starts users `u1` through `u5` on HTTP ports `19081`–`19085`. `test_chat.py` merges the nodes and exercises messaging, groups, and recovery. Run `test_boundary.py` on that same cluster. For the full suite, including task scenarios and two seeded fuzz runs, use `./run_acceptance.sh` instead.

The hub-loss scenario temporarily gives `c2` and `c3` separate container networks on which only `c1` is reachable. It checks their only peer before killing the hub, observes zero sessions and a pending message in each direction, then restores network access. Both messages must arrive and be receipted over new paths **before** restarting `c1`. It does not manually reconnect the nodes.

The separate single-link failure tests use the container CLI to run a temporary `socat` proxy from the chat image. They dial through it with `POST /connect`, stop the proxy, and verify that the WSS session disappeared on both nodes. The read-only `GET /mesh-sessions` response includes `links`, keyed by peer node ID, with each session's `id` and `endpoint`. A replacement session can appear before the next poll.

## Follow a message

1. `POST /dm` records a message in the sender's outbox. `sent` means the peer accepted the stream, not that it saved the message.
2. If the recipient is unreachable, the message stays `pending`. `POST /flush` retries it with the same message ID so the recipient can discard duplicates.
3. Viewing an inbox with `GET /messages` or reading a message with `POST /read` saves the seen state and the corresponding pending receipt in the same JSON replacement, before trying to send it. Delivery alone does not mark the message read.
4. If the author is offline, call `POST /flush` on the reader after the author reconnects. The receipt keeps its own local outbox `msg_id`, but sends `original_msg_id` as the wire message ID to the saved author node, not the last relay. Older pending receipts without `original_msg_id` stay in the outbox and count toward `still_pending`: the reader cannot safely infer which message to mark as read.

New message IDs include the author node. The inbox deduplicates by the stream's declared origin, author and original ID, not by ID alone. For older data, `POST /read` returns 409 if the ID is ambiguous; viewing the inbox can still process both messages. A receipt must match the original recipient node, user and group. These checks associate messages in this trusted example; they are not end-to-end authentication. The file store illustrates process restarts and write errors, not power-loss durability.

`POST /merge-chat` merges nodes using a credential fetched from the bootstrap's `GET /merge-token`. It returns `{"merged":true}` on success; `/tasks` displays the operation as `Merge`. This is separate from `POST /groups/{name}/join`, which edits a chat group.

A group roster is one replicated resource, not a distributed membership transaction. A local version check protects a join against concurrent updates already visible on that node. Two nodes editing different copies can still overwrite each other's changes when the winning version converges. The example waits for each update to propagate before the next join.

See [the HTTP handlers](src/http.rs), [chat protocol](src/chat.rs), and [local store](src/store.rs). For an example of a custom transport, see [the Unix socket provider](src/unix_transport.rs). Both the built-in `tcp://` and the example's `unix://` transports carry plaintext; use `tls://` or `wss://` for encrypted connections.
