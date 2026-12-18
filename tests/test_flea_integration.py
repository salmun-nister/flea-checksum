"""End-to-end integration tests running through the real Flea plugin supervisor."""

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PLUGIN_ID = "salmun-nister.flea-checksum"


@unittest.skipUnless(shutil.which("flea"), "flea binary not installed")
class FleaSupervisorIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.sandbox = tempfile.mkdtemp(prefix="flea-checksum-xdg-")
        with open(os.path.join(self.sandbox, ".flea-test-sandbox"), "w", encoding="utf-8") as f:
            f.write("flea-plugin-development\n")

        self.env = os.environ.copy()
        self.env["XDG_CONFIG_HOME"] = os.path.join(self.sandbox, "config")
        self.env["XDG_DATA_HOME"] = os.path.join(self.sandbox, "data")
        self.env["XDG_CACHE_HOME"] = os.path.join(self.sandbox, "cache")
        self.env["XDG_STATE_HOME"] = os.path.join(self.sandbox, "state")
        for key in ("XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "XDG_STATE_HOME"):
            os.makedirs(self.env[key], exist_ok=True)

        self.files_dir = os.path.join(self.sandbox, "files")
        os.makedirs(self.files_dir, exist_ok=True)

    def tearDown(self) -> None:
        shutil.rmtree(self.sandbox, ignore_errors=True)

    def _flea_cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["flea", *args],
            env=self.env,
            text=True,
            capture_output=True,
            timeout=15,
            check=False,
        )

    def test_full_lifecycle_and_runtime_actions(self) -> None:
        # 1. Validate, add, and list via CLI.
        res = self._flea_cli("plugin", "validate", REPO_ROOT)
        self.assertEqual(res.returncode, 0, msg=res.stderr)

        res = self._flea_cli("plugin", "add", REPO_ROOT)
        self.assertEqual(res.returncode, 0, msg=res.stderr)

        # Prepare test fixture files.
        sample = os.path.join(self.files_dir, "release.bin")
        with open(sample, "wb") as f:
            f.write(b"flea-checksum-payload")
        expected = hashlib.sha256(b"flea-checksum-payload").hexdigest()

        sums = os.path.join(self.files_dir, "SHA256SUMS")
        with open(sums, "w", encoding="utf-8") as f:
            f.write(f"{expected}  release.bin\n")
            f.write(f"{'0' * 64}  other-arch-1.bin\n")
            f.write(f"{'1' * 64}  other-arch-2.bin\n")

        fifo = os.path.join(self.files_dir, "pipe.fifo")
        os.mkfifo(fifo)

        # 2. Drive real Flea backend supervisor.
        proc = subprocess.Popen(
            ["flea", "--backend"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=self.env,
        )
        assert proc.stdin and proc.stdout and proc.stderr
        try:
            def send(obj: dict) -> None:
                proc.stdin.write(json.dumps(obj) + "\n")
                proc.stdin.flush()

            def wait_for(req_id: int, event_type: str) -> dict:
                while True:
                    line = proc.stdout.readline()
                    if not line:
                        raise AssertionError(
                            f"EOF waiting for {event_type} id={req_id}; stderr={proc.stderr.read()}"
                        )
                    msg = json.loads(line)
                    if msg.get("id") == req_id and msg.get("t") == event_type:
                        return msg

            # Enable and confirm healthy startup (no failure).
            send({"c": "plugins", "op": "enable", "id": 1, "plugin": PLUGIN_ID})
            op1 = wait_for(1, "pluginop")
            self.assertTrue(op1["ok"], msg=op1)
            list1 = wait_for(1, "plugins")
            plug = next(p for p in list1["plugins"] if p["id"] == PLUGIN_ID)
            self.assertTrue(plug["enabled"])
            self.assertEqual(plug["failure"], "")

            # Disable notify & clipboard in settings, and test integer clamping (99 -> 26).
            send({"c": "plugins", "op": "set", "id": 2, "plugin": PLUGIN_ID, "key": "notify", "value": False})
            wait_for(2, "plugins")
            send({"c": "plugins", "op": "set", "id": 3, "plugin": PLUGIN_ID, "key": "copyToClipboard", "value": False})
            wait_for(3, "plugins")
            send({"c": "plugins", "op": "set", "id": 4, "plugin": PLUGIN_ID, "key": "timeoutSec", "value": 99})
            list4 = wait_for(4, "plugins")
            plug4 = next(p for p in list4["plugins"] if p["id"] == PLUGIN_ID)
            self.assertEqual(plug4["settings"]["timeoutSec"], 26)
            self.assertEqual(plug4["failure"], "")

            # Mode 1: calculate
            send({
                "c": "plugins",
                "op": "runtime",
                "id": 10,
                "plugin": PLUGIN_ID,
                "request": {
                    "op": "run",
                    "action": "calculate",
                    "paths": [sample],
                    "settings": plug4["settings"],
                },
            })
            rt10 = wait_for(10, "pluginruntime")
            self.assertTrue(rt10["ok"], msg=rt10)
            self.assertIn(expected, rt10["message"]["message"])

            # Mode 3: verify-file with checksum file alone (1 OK + 2 not present)
            send({
                "c": "plugins",
                "op": "runtime",
                "id": 11,
                "plugin": PLUGIN_ID,
                "request": {
                    "op": "run",
                    "action": "verify-file",
                    "paths": [sums],
                    "settings": plug4["settings"],
                },
            })
            rt11 = wait_for(11, "pluginruntime")
            self.assertTrue(rt11["ok"], msg=rt11)
            self.assertEqual(rt11["message"]["message"], "release.bin - OK (2 not present)")

            # Mode 2: verify-file with target + checksum file selected together
            send({
                "c": "plugins",
                "op": "runtime",
                "id": 12,
                "plugin": PLUGIN_ID,
                "request": {
                    "op": "run",
                    "action": "verify-file",
                    "paths": [sample, sums],
                    "settings": plug4["settings"],
                },
            })
            rt12 = wait_for(12, "pluginruntime")
            self.assertTrue(rt12["ok"], msg=rt12)
            self.assertEqual(rt12["message"]["message"], "release.bin - OK")

            # Verify-input mismatch -> ordinary operation error (plugin remains healthy!)
            send({
                "c": "plugins",
                "op": "runtime",
                "id": 13,
                "plugin": PLUGIN_ID,
                "request": {
                    "op": "run",
                    "action": "verify-input",
                    "paths": [sample],
                    "settings": plug4["settings"],
                    "input": {"checksum": "0" * 64},
                },
            })
            rt13 = wait_for(13, "pluginruntime")
            self.assertFalse(rt13["ok"])
            self.assertEqual(rt13["code"], "operation")
            self.assertEqual(rt13["error"], "release.bin - FAILED")

            # Hardening: FIFO returns clean operation error without stalling or failing plugin
            send({
                "c": "plugins",
                "op": "runtime",
                "id": 14,
                "plugin": PLUGIN_ID,
                "request": {
                    "op": "run",
                    "action": "calculate",
                    "paths": [fifo],
                    "settings": plug4["settings"],
                },
            })
            rt14 = wait_for(14, "pluginruntime")
            self.assertFalse(rt14["ok"])
            self.assertEqual(rt14["code"], "operation")
            self.assertIn("FIFO", rt14["error"])

            # Confirm plugin is STILL healthy (no failure recorded) after operation errors
            send({"c": "plugins", "op": "list", "id": 15})
            list15 = wait_for(15, "plugins")
            plug15 = next(p for p in list15["plugins"] if p["id"] == PLUGIN_ID)
            self.assertEqual(plug15["failure"], "")

            proc.stdin.close()
            proc.wait(timeout=5)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
            for stream in (proc.stdin, proc.stdout, proc.stderr):
                if stream is not None and not stream.closed:
                    stream.close()

        # 3. Disable and remove via CLI.
        res = self._flea_cli("plugin", "disable", PLUGIN_ID)
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        res = self._flea_cli("plugin", "remove", PLUGIN_ID)
        self.assertEqual(res.returncode, 0, msg=res.stderr)


if __name__ == "__main__":
    unittest.main()
