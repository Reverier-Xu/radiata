"""Test-only TCP cables for the example meshes. No node control hook."""

import os
import subprocess
import sys
import time
import uuid
from contextlib import contextmanager


@contextmanager
def relay(target: str, *, network: str, engine: str):
    """Run only socat in a disposable container using the node's own image."""
    name = f"cable-{uuid.uuid4().hex}"
    image = subprocess.check_output(
        [engine, "inspect", "--format", "{{.Image}}", target], text=True
    ).strip()
    try:
        subprocess.run([
            engine, "run", "-d", "--name", name, "--network", network,
            "--entrypoint", "/usr/bin/socat", image, "-d", "-d",
            "TCP4-LISTEN:9443,reuseaddr,fork", f"TCP4:{target}:9443",
        ], check=True, stdout=subprocess.DEVNULL)
        deadline = time.monotonic() + 10
        while True:
            logs = subprocess.check_output([engine, "logs", name], stderr=subprocess.STDOUT, text=True)
            if "listening on" in logs:
                break
            if time.monotonic() >= deadline:
                raise RuntimeError(f"test cable did not start: {logs}")
            time.sleep(0.1)
        yield f"wss://{name}:9443"
    finally:
        # Terminate the forwarding streams as well as the listener, leaving
        # both nodes, their other edges and their HTTP control planes alive.
        subprocess.run([engine, "rm", "-f", "-v", name], check=sys.exc_info()[0] is None,
                       stdout=subprocess.DEVNULL)


def cut_link(left: int, right: int, ids: dict[int, str], http, *,
             prefix: str, network: str, sessions_path: str, engine: str | None = None) -> float:
    """Cut one verified live edge; return the wall time just before the cut."""
    source, target = sorted((left, right), key=ids.__getitem__)

    def pair():
        return tuple(http("GET", node, sessions_path)["links"].get(ids[peer], {})
                     for node, peer in ((source, target), (target, source)))

    # A dial from the smaller id owns a crossed connection. This only
    # installs the test cable; replacing a session is not the failure.
    with relay(f"{prefix}{target}", network=network,
               engine=engine or os.environ.get("CONTAINER_ENGINE", "podman")) as endpoint:
        previous = pair()
        if not all(link.get("id") for link in previous):
            raise AssertionError(f"no existing edge between {left} and {right}: {previous}")
        http("POST", source, "/connect", {"endpoint": endpoint, "node_id": ids[target]})
        deadline = time.monotonic() + 15
        while True:
            active = pair()
            if active[0].get("endpoint") == endpoint and all(
                new.get("id") and new["id"] != old.get("id") for old, new in zip(previous, active)
            ):
                break
            if time.monotonic() >= deadline:
                raise AssertionError(f"could not verify both ends of {endpoint}: {active}")
            time.sleep(0.05)
        cut_at = time.time()
    deadline = time.monotonic() + 15
    while True:
        current = pair()
        if all(now.get("id") != old["id"] for now, old in zip(current, active)):
            return cut_at
        if time.monotonic() >= deadline:
            raise AssertionError(f"cut cable still has a live session: {current}")
        time.sleep(0.05)
