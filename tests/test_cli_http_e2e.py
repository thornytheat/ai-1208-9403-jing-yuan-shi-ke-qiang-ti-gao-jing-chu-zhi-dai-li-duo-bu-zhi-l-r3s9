"""End-to-end tests covering runtime version propagation, CLI subcommands, and live HTTP server."""

from __future__ import annotations

import base64
import contextlib
import io
import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

from etch_chamber_fsm.cli import main as cli_main
from etch_chamber_fsm.runtime import ChamberRemediationRuntime
from etch_chamber_fsm.server import create_http_server


class TestCliHttpEndToEnd(unittest.TestCase):
    def _http_json(self, url: str, method: str = "GET", body: dict | None = None) -> tuple[int, dict]:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {"Content-Type": "application/json"} if body is not None else {}
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as err:
            return err.code, json.loads(err.read().decode("utf-8"))

    def test_runtime_demo_workload_commits_safe_chamber_and_blocks_override_chamber(self) -> None:
        with tempfile.TemporaryDirectory(prefix="etch_e2e_demo_") as tmpdir:
            rt = ChamberRemediationRuntime(data_dir=tmpdir)
            try:
                summary = rt.run_demo_workload()
            finally:
                rt.close()
            by_cid = {c["chamber_id"]: c for c in summary["chambers"]}
            ch1 = by_cid["CH-01"]
            ch2 = by_cid["CH-02"]
            self.assertEqual([a["operation"] for a in ch1["committed_actions"]], ["inspect", "purge", "stabilize", "ramp", "vent"])
            self.assertEqual(len(ch1["quarantine_records"]), 0)
            self.assertEqual(ch1["lock_state"]["phase"], "VENTED")

            self.assertEqual([a["operation"] for a in ch2["committed_actions"]], ["purge", "stabilize", "vent"])
            self.assertEqual(len(ch2["quarantine_records"]), 1)
            self.assertIn(ch2["quarantine_records"][0]["error_code"], ("PRIV_UNAUTHORIZED_ROLE", "PRIV_OVERRIDE_BLOCKED"))
            self.assertEqual(ch2["lock_state"]["phase"], "VENTED")

    def test_policy_activation_propagates_stale_version_freeze_across_modules(self) -> None:
        with tempfile.TemporaryDirectory(prefix="etch_e2e_ver_") as tmpdir:
            rt = ChamberRemediationRuntime(data_dir=tmpdir)
            try:
                sess = rt.open_session("CH-10", "eng-1", role="process_eng")
                self.assertEqual(sess["policy_version"], 1)
                r1 = rt.stream_chunk("CH-10", b'<<STEP seq=1 op=purge chamber=CH-10>><param gas="N2"><<END>>\n')
                self.assertEqual(len(r1["committed_steps"]), 1)

                act = rt.activate_policy({"max_rf_watts": 800.0}, freeze_chambers=["CH-10"], freeze_reason="tighten_rf")
                self.assertEqual(act["policy_version"], 2)
                self.assertEqual(act["affected_chambers"], ["CH-10"])

                r2 = rt.stream_chunk("CH-10", b'<<STEP seq=2 op=stabilize chamber=CH-10>><param pressure_mtorr="20"><<END>>\n', eof=True)
                self.assertEqual(len(r2["committed_steps"]), 0)
                self.assertEqual(len(r2["quarantined"]), 1)
                self.assertEqual(r2["quarantined"][0]["error_code"], "CHK_STALE_REVISION")
                self.assertTrue(r2["chamber_frozen"])
            finally:
                rt.close()

    def test_cli_demo_subcommand_outputs_valid_json(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli_main(["demo"])
        self.assertEqual(rc, 0)
        payload = json.loads(buf.getvalue())
        self.assertEqual(payload["workload_id"], "fab-etch-alarm-remediation-v1")
        self.assertEqual(len(payload["chambers"]), 2)

    def test_cli_bench_subcommand_outputs_metrics(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli_main(["bench", "--chunks", "80", "--seed", "7"])
        self.assertEqual(rc, 0)
        payload = json.loads(buf.getvalue())
        self.assertEqual(payload["chunks_processed"], 80)
        self.assertTrue(payload["bounded_memory_ok"])

    def test_cli_fuzz_subcommand_passes_all_vectors(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli_main(["fuzz", "--seed", "42", "--cases", "6"])
        self.assertEqual(rc, 0)
        payload = json.loads(buf.getvalue())
        self.assertEqual(payload["passed_cases"], 6)
        self.assertTrue(payload["split_invariance_passed"])

    def test_live_http_server_full_session_stream_actions_and_policy_api(self) -> None:
        with tempfile.TemporaryDirectory(prefix="etch_http_") as tmpdir:
            server = create_http_server(host="127.0.0.1", port=0, data_dir=tmpdir)
            port = server.server_address[1]
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            base = f"http://127.0.0.1:{port}"
            try:
                st, health = self._http_json(f"{base}/healthz")
                self.assertEqual(st, 200)
                self.assertEqual(health["status"], "ok")

                st, routes = self._http_json(f"{base}/routes")
                self.assertEqual(st, 200)
                self.assertGreaterEqual(len(routes["routes"]), 6)

                st, opened = self._http_json(
                    f"{base}/api/v1/chambers/sessions",
                    method="POST",
                    body={"chamber_id": "CH-88", "principal_id": "eng-88", "role": "process_eng"},
                )
                self.assertEqual(st, 201)
                sid = opened["session_id"]

                part1 = b"@TELEMETRY chamber=CH-88 alarm=OK\n<<STEP seq=1 op=purge chamber=CH-88>><param gas=\"N"
                part2 = b"2\" gas_sccm=\"140\"><<END>>\n<<STEP seq=2 op=stabilize chamber=CH-88>><param pressure_mtorr=\"25\"><<END>>\n"

                st1, r1 = self._http_json(
                    f"{base}/api/v1/chambers/CH-88/stream",
                    method="POST",
                    body={"session_id": sid, "chunk_b64": base64.b64encode(part1).decode("ascii"), "eof": False},
                )
                self.assertEqual(st1, 200)
                self.assertEqual(len(r1["early_emitted"]), 1)
                self.assertEqual(len(r1["committed_steps"]), 0)

                st2, r2 = self._http_json(
                    f"{base}/api/v1/chambers/CH-88/stream",
                    method="POST",
                    body={"session_id": sid, "chunk_b64": base64.b64encode(part2).decode("ascii"), "eof": True},
                )
                self.assertEqual(st2, 200)
                self.assertEqual(len(r2["committed_steps"]), 2)
                self.assertEqual(r2["phase"], "STABILIZED")

                st3, actions = self._http_json(f"{base}/api/v1/chambers/CH-88/actions")
                self.assertEqual(st3, 200)
                self.assertEqual(len(actions["committed_actions"]), 2)
                self.assertEqual(len(actions["telemetry_events"]), 1)

                st4, pol = self._http_json(
                    f"{base}/api/v1/policies/activate",
                    method="POST",
                    body={"overrides": {"max_rf_watts": 950.0}, "freeze_chambers": ["CH-88"]},
                )
                self.assertEqual(st4, 200)
                self.assertEqual(pol["policy_version"], 2)
                self.assertEqual(pol["affected_chambers"], ["CH-88"])
            finally:
                server.shutdown()
                server.server_close()
                server.runtime.close()
                thread.join(timeout=3)


if __name__ == "__main__":
    unittest.main()
