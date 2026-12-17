import os
import stat
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import capture


class CaptureTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.destination = Path(self.temp.name) / "private" / "token.txt"
        os.environ["BEE_TOKEN_CAPTURE_FILE"] = str(self.destination)
        os.environ["BEE_PROXY_CLIENT_NETWORK"] = "192.0.2.0/24"
        self.logs = []
        self.shutdowns = 0

    def tearDown(self):
        self.temp.cleanup()

    def flow(self, host="auth.beeai-services.com", path="/users/sessions/token", status=200):
        return SimpleNamespace(
            metadata={},
            request=SimpleNamespace(
                method="POST",
                host=host,
                path=path,
                headers={"x-bee-token": "test-only-token"},
            ),
            response=SimpleNamespace(status_code=status),
        )

    def run_flow(self, flow):
        with patch.object(capture.ctx, "log", create=True) as log, patch.object(capture.ctx, "master", create=True) as master:
            log.info.side_effect = self.logs.append
            master.shutdown.side_effect = self.stopped
            capture.request(flow)
            capture.response(flow)

    def stopped(self):
        self.shutdowns += 1

    def test_accepted_token_is_private_and_stops_proxy(self):
        self.run_flow(self.flow())
        self.assertEqual(self.destination.read_text().strip(), "test-only-token")
        self.assertEqual(stat.S_IMODE(self.destination.stat().st_mode), 0o600)
        self.assertEqual(self.shutdowns, 1)
        self.assertNotIn("test-only-token", " ".join(self.logs))

    def test_rejected_exchange_is_not_saved(self):
        self.run_flow(self.flow(status=400))
        self.assertFalse(self.destination.exists())
        self.assertEqual(self.shutdowns, 0)

    def test_other_host_and_path_are_ignored(self):
        self.run_flow(self.flow(host="example.com"))
        self.run_flow(self.flow(path="/other"))
        self.assertFalse(self.destination.exists())

    def test_client_network_allowlist(self):
        local = SimpleNamespace(peername=("192.0.2.130", 12345), error=None)
        outside = SimpleNamespace(peername=("198.51.100.1", 12345), error=None)
        with patch.object(capture.ctx, "log", create=True):
            capture.client_connected(local)
            capture.client_connected(outside)
        self.assertIsNone(local.error)
        self.assertIsNotNone(outside.error)


if __name__ == "__main__":
    unittest.main()
