from __future__ import annotations

import tempfile
import time
import unittest
from pathlib import Path

from filetrans import config

try:
    import flask  # noqa: F401

    HAS_FLASK = True
except ImportError:  # pragma: no cover - depends on the environment
    HAS_FLASK = False


@unittest.skipUnless(HAS_FLASK, "flask is not installed")
class WebUiTests(unittest.TestCase):
    def setUp(self) -> None:
        from filetrans.web import create_app

        self._tmp = tempfile.TemporaryDirectory()
        base = Path(self._tmp.name) / ".ft"
        self._saved = (config.CONFIG_DIR, config.HOSTS_FILE, config.OPLOG_FILE)
        config.CONFIG_DIR = base
        config.HOSTS_FILE = base / "hosts.tsv"
        config.OPLOG_FILE = base / "operation.jl"
        self.client = create_app().test_client()

    def tearDown(self) -> None:
        config.CONFIG_DIR, config.HOSTS_FILE, config.OPLOG_FILE = self._saved
        self._tmp.cleanup()

    def test_index_renders_without_saved_hosts(self) -> None:
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn("filetrans", response.get_data(as_text=True))

    def test_saved_host_is_rendered_with_click_to_fill_data(self) -> None:
        self.client.post("/hosts", data={"host": "10.0.0.2", "port": "14605", "token": "sekrit", "note": "lab"})
        body = self.client.get("/").get_data(as_text=True)
        self.assertIn('class="host-row"', body)
        self.assertIn('data-host="10.0.0.2"', body)
        self.assertIn('data-port="14605"', body)
        # The web UI is unauthenticated and can be bound beyond loopback, so a saved
        # token must never reach the browser; only an opaque handle for it does.
        self.assertNotIn("sekrit", body)
        self.assertIn("data-host-id=", body)
        # The operation form must expose the ids the click handler writes into.
        for element_id in ("op-host", "op-port", "op-token", "op-saved-host"):
            self.assertIn(f'id="{element_id}"', body)
        self.assertIn("hostRows.forEach", body)

    def test_saved_host_token_is_resolved_server_side(self) -> None:
        from filetrans.web import saved_host_id

        self.client.post("/hosts", data={"host": "10.0.0.2", "port": "14605", "token": "sekrit", "note": "lab"})
        seen: list[str] = []

        def fake_list(cfg, path):
            seen.append(cfg.token)
            return {"entries": []}

        import filetrans.web as web_module

        original = web_module.remote_list
        web_module.remote_list = fake_list
        try:
            response = self.client.post(
                "/ops",
                data={
                    "host": "10.0.0.2",
                    "port": "14605",
                    "token": "",
                    "saved_host": saved_host_id("10.0.0.2", "14605"),
                    "mode": "list",
                    "target": "/srv",
                },
            )
            self.assertEqual(response.status_code, 302)
            for _ in range(100):
                if seen:
                    break
                time.sleep(0.02)
        finally:
            web_module.remote_list = original
        self.assertEqual(seen, ["sekrit"])

    def test_operation_without_a_token_is_rejected(self) -> None:
        response = self.client.post(
            "/ops", data={"host": "h", "port": "1", "token": "", "mode": "list", "target": "/x"}
        )
        self.assertEqual(response.status_code, 400)
        response = self.client.post(
            "/ops",
            data={"host": "h", "port": "1", "token": "", "saved_host": "deadbeefdeadbeef", "mode": "list"},
        )
        self.assertEqual(response.status_code, 400)

    def test_worker_count_is_bounded(self) -> None:
        from filetrans.protocol import MAX_WORKERS

        base = {"host": "h", "port": "1", "token": "t", "mode": "get", "source": "x"}
        response = self.client.post("/ops", data={**base, "workers": str(MAX_WORKERS + 1)})
        self.assertEqual(response.status_code, 400)

    def test_host_form_rejects_a_non_numeric_port(self) -> None:
        response = self.client.post("/hosts", data={"host": "h", "port": "abc", "token": "t"})
        self.assertEqual(response.status_code, 400)

    def test_operation_form_rejects_invalid_parameters(self) -> None:
        base = {"host": "h", "port": "1", "token": "t", "mode": "get", "source": "x"}
        self.assertEqual(self.client.post("/ops", data={**base, "port": "nope"}).status_code, 400)
        self.assertEqual(self.client.post("/ops", data={**base, "workers": "0"}).status_code, 400)
        self.assertEqual(self.client.post("/ops", data={**base, "block_size": "0"}).status_code, 400)
        self.assertEqual(self.client.post("/ops", data={"mode": "get"}).status_code, 400)

    def test_operation_id_is_validated(self) -> None:
        self.assertEqual(self.client.get("/ops/<script>alert(1)</script>").status_code, 404)
        self.assertEqual(self.client.get("/ops/" + "z" * 32).status_code, 404)
        self.assertEqual(self.client.get("/api/ops/not-a-hex-id").status_code, 404)
        self.assertEqual(self.client.get("/api/ops/" + "a" * 32).status_code, 404)

    def test_valid_operation_id_renders_and_reports_progress(self) -> None:
        # An unreachable host makes the background worker fail quickly.
        response = self.client.post(
            "/ops",
            data={"host": "127.0.0.1", "port": "1", "token": "t", "mode": "list", "target": ".", "not_safe": "1"},
        )
        self.assertEqual(response.status_code, 302)
        op_id = response.headers["Location"].rsplit("/", 1)[-1]
        self.assertEqual(len(op_id), 32)
        self.assertEqual(self.client.get(f"/ops/{op_id}").status_code, 200)
        payload = self.client.get(f"/api/ops/{op_id}").get_json()
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["operation"]["mode"], "list")

    def test_saved_hosts_are_not_readable_by_other_users(self) -> None:
        import stat

        self.client.post("/hosts", data={"host": "h", "port": "1", "token": "t", "note": ""})
        self.assertEqual(stat.S_IMODE(config.HOSTS_FILE.stat().st_mode), 0o600)


if __name__ == "__main__":
    unittest.main()


@unittest.skipUnless(HAS_FLASK, "flask is not installed")
class HostFormValidationTests(unittest.TestCase):
    """Missing or malformed fields must be a 400, not a 500."""

    def setUp(self) -> None:
        from filetrans.web import create_app

        self._tmp = tempfile.TemporaryDirectory()
        base = Path(self._tmp.name) / ".ft"
        self._saved = (config.CONFIG_DIR, config.HOSTS_FILE, config.OPLOG_FILE)
        config.CONFIG_DIR = base
        config.HOSTS_FILE = base / "hosts.tsv"
        config.OPLOG_FILE = base / "operation.jl"
        self.client = create_app().test_client()

    def tearDown(self) -> None:
        config.CONFIG_DIR, config.HOSTS_FILE, config.OPLOG_FILE = self._saved
        self._tmp.cleanup()

    def test_missing_host_is_a_bad_request(self) -> None:
        # host and token were read outside the try block, so their KeyError became a 500.
        response = self.client.post("/hosts", data={"port": "14605", "token": "t"})
        self.assertEqual(response.status_code, 400)

    def test_missing_token_is_a_bad_request(self) -> None:
        response = self.client.post("/hosts", data={"host": "h", "port": "14605"})
        self.assertEqual(response.status_code, 400)

    def test_out_of_range_port_is_a_bad_request(self) -> None:
        response = self.client.post("/hosts", data={"host": "h", "port": "99999", "token": "t"})
        self.assertEqual(response.status_code, 400)

    def test_separator_in_a_field_is_a_bad_request(self) -> None:
        response = self.client.post(
            "/hosts",
            data={"host": "h\nevil.example\t1\tstolen", "port": "1", "token": "t"},
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(config.load_host_entries(), [])
