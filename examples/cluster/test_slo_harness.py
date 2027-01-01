"""Deterministic checks of test_slo's decision boundary; no cluster required."""

import io
import json
import tempfile
import unittest
import urllib.error
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

import test_slo as slo


class SloHarnessTest(unittest.TestCase):
    def setUp(self):
        self.ids = {i: f"id-{i}" for i in range(1, 10)}
        self.now = 0
        self.writes = 0
        self.version = {"writer": self.ids[6], "timestamp_millis": 1234,
                        "digest": "ab" * 32, "removal": False}
        self.change_last = lambda view: None
        self.replace(slo.time, "monotonic_ns", lambda: self.now)
        self.replace(slo.time, "sleep", self.sleep)
        self.replace(slo, "http", self.http)

    def replace(self, obj, name, value):
        replacement = patch.object(obj, name, value)
        replacement.start()
        self.addCleanup(replacement.stop)

    def sleep(self, seconds):
        self.now += round(seconds * 1e9)

    def http(self, method, node, path, body=None, timeout=None):
        self.assertGreater(timeout, 0)
        self.assertLessEqual(timeout, 10)
        self.sleep(0.001)
        if path == "/merge":
            return {"merged": True, "peer": self.ids[1]}
        if path == "/stream-probe":
            return {"admission_ack_us": 10}
        if path == "/packets/routed":
            return {"admission_ack_us": 15, "destination": self.ids[9]}
        if method != "GET":
            self.writes += 1
            self.body = body
            self.path = path
            if method == "POST":
                self.assertEqual((node, path), (5, "/metadata"))
                return {"revision": 47}
            self.assertEqual((node, method), (6, "PUT"))
            return {"accepted": True, "is_winner": True, "version": self.version.copy()}
        if path == "/status":
            self.assertNotEqual(node, 5)
            view = {"revision": 47, "labels": self.body["labels"].copy()}
            if node == 9:
                self.change_last(view)
            return {"node_id": self.ids[node], "member_metadata": {self.ids[5]: view},
                    "member_statuses": {self.ids[5]: "unreachable" if node == 9 else "reachable"}}
        self.assertNotEqual(node, 6)
        self.assertEqual(path, self.path)
        view = {"name": path.removeprefix("/resources/"), "version": self.version.copy(),
                "labels": {**self.body, "custom": {}}}
        if node == 9:
            self.change_last(view)
        return view

    def measure(self, stratum):
        record = {"stratum": stratum, "run": 1, "index": 1}
        slo.sample(record, self.ids)
        return record

    def test_one_lagging_peer_blocks_each_write_even_when_seven_match(self):
        for stratum, fault in [
            ("node-metadata", lambda v: v.update(revision=46)),
            ("node-metadata", lambda v: v.update(revision=48)),
            ("node-metadata", lambda v: v.update(labels={slo.SLO_LABEL: "previous"})),
            ("resource-metadata", lambda v: v.update(name="wrong")),
            ("resource-metadata", lambda v: v["labels"].update(uri="old")),
            ("resource-metadata", lambda v: v["version"].update(timestamp_millis=1233)),
            ("resource-metadata", lambda v: v["version"].update(digest="ff" * 32)),
            ("resource-metadata", lambda v: v["version"].update(writer=self.ids[1])),
            ("resource-metadata", lambda v: v["version"].update(removal=True)),
        ]:
            with self.subTest(stratum=stratum, fault=fault):
                self.change_last = fault
                before = self.writes
                sample = self.measure(stratum)
                self.assertEqual(self.writes, before + 1)
                self.assertEqual(sample["pending"], [9])
                self.assertNotEqual(sample["outcome"], "ok")
                self.assertEqual(sample["elapsed_ms"], 10000)

    def test_local_writes_without_readable_peers_fail_even_with_audit(self):
        def local_only(method, *args, **kwargs):
            if method == "GET":
                raise ConnectionError("unreachable")
            return self.http(method, *args, **kwargs)

        with tempfile.TemporaryDirectory() as directory, redirect_stdout(io.StringIO()):
            path = Path(directory) / "report.json"
            with patch.multiple(slo, http=local_only, REPORT=path):
                samples = slo.run_samples(self.ids)
                self.assertFalse(slo.write_report(samples, self.ids, {"ok": True}))
            report = json.loads(path.read_text())
            self.assertEqual(len(report["samples"]), 125)
            self.assertEqual(self.writes, 50)
            self.assertEqual(report["result"], "fail")
            for stratum in ("node-metadata", "resource-metadata"):
                self.assertEqual(report["summary"][stratum]["ok"], 0)

    def test_first_404_then_real_match_includes_write_and_wait(self):
        def not_yet(_):
            self.change_last = lambda view: None
            raise urllib.error.HTTPError("url", 404, "absent", {}, None)

        self.change_last = not_yet
        sample = self.measure("resource-metadata")
        self.assertEqual(sample["outcome"], "ok")
        self.assertEqual(self.writes, 1)
        self.assertEqual(sample["slowest_observation_ms"], 110)
        self.assertEqual(sample["observations"][9]["view"], sample["expected"])
        self.assertEqual(sample["elapsed_ms"], 110)

    def test_matching_response_one_nanosecond_late_fails(self):
        self.change_last = lambda _: self.sleep(9.991000001)
        sample = self.measure("node-metadata")
        self.assertGreater(sample["elapsed_ms"], 10000)
        self.assertNotEqual(sample["outcome"], "ok")
        self.assertEqual(sample["pending"], [9])

    def test_invalid_write_ack_or_packet_response_fails(self):
        for stratum, response in [
            ("resource-metadata", {"accepted": True, "is_winner": False, "version": self.version}),
            ("resource-metadata", {"accepted": True, "is_winner": True, "version": {}}),
            ("node-metadata", {"revision": True}),
            ("admission", {"merged": False}),
            ("direct-packet", {"probe_streams_consumed": 1}),
            ("routed-packet", {"destination": self.ids[8], "admission_ack_us": 1}),
        ]:
            with self.subTest(stratum=stratum), patch.object(slo, "http", return_value=response):
                self.assertNotEqual(self.measure(stratum)["outcome"], "ok")

    def test_report_needs_all_samples_and_current_audit_evidence_before_pass(self):
        with tempfile.TemporaryDirectory() as directory:
            logs = Path(directory)
            report = logs / "report.json"
            events = "".join(f"DEBUG \033[2maudit\033[0m: {e} field=value\n" for e in slo.AUDIT_EVENTS)
            for node in self.ids:
                (logs / f"n{node}.log").write_text(events)

            def append_logs(*_):
                for node in self.ids:
                    with (logs / f"n{node}.log").open("a") as log:
                        log.write(new_data)

            with patch.multiple(slo, LOG_DIR=logs, REPORT=report, wait_ready=lambda: None,
                                merge_phase=lambda: None, wait_members=lambda n: None,
                                shape_topology=lambda: self.ids, label_target_and_wait=append_logs):
                new_data = events.replace("audit", "other")
                output = io.StringIO()
                with redirect_stdout(output), self.assertRaises(SystemExit):
                    slo.main()
                self.assertNotIn("PASS", output.getvalue())
                failed = json.loads(report.read_text())
                self.assertEqual(failed["result"], "fail")
                self.assertEqual(len(failed["samples"]), 125)
                self.assertEqual(failed["audit"]["missing"], list(slo.AUDIT_EVENTS))
                new_data = events
                with redirect_stdout(io.StringIO()):
                    slo.main()
                    passed = json.loads(report.read_text())
                    self.assertEqual(passed["result"], "pass")
                    self.assertFalse(slo.write_report(passed["samples"][:-1], self.ids, passed["audit"]))
                    for sample in passed["samples"]:
                        if sample["stratum"].endswith("metadata"):
                            self.assertEqual(len(sample["observations"]), 8)
                            self.assertFalse(sample["pending"])


if __name__ == "__main__":
    unittest.main()
