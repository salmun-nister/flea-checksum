"""Unit, hardening, and protocol tests for salmun-nister.flea-checksum."""

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from flea_checksum.actions import (
    run_calculate,
    run_verify_file,
    run_verify_input,
)
from flea_checksum.desktop import DesktopBridge
from flea_checksum.errors import (
    DeadlineExceeded,
    NotRegularFileError,
    OperationError,
    UnsafePathError,
    sanitize_display,
)
from flea_checksum.hasher import Budget, hash_file, read_small_text_file
from flea_checksum.parser import (
    infer_sidecar_target_name,
    parse_checksum_text,
    parse_inline_checksum,
    resolve_safe_entry_path,
)
from flea_checksum.settings import PluginSettings


class RecordingDesktop(DesktopBridge):
    def __init__(self) -> None:
        super().__init__()
        self.copied: list[str] = []
        self.notifications: list[tuple[str, list[str], str]] = []

    def copy(self, text: str) -> bool:
        self.copied.append(text)
        return True

    def notify(self, title: str, lines: list[str], *, urgency: str = "normal") -> bool:
        self.notifications.append((title, list(lines), urgency))
        return True


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class ParserTests(unittest.TestCase):
    def test_gnu_bsd_and_pgp_clearsigned_formats(self) -> None:
        h1 = _sha256_bytes(b"alpha")
        h2 = _sha256_bytes(b"beta")
        h3 = hashlib.md5(b"gamma").hexdigest()
        h4 = hashlib.blake2b(b"delta", digest_size=32).hexdigest()

        text = (
            "\ufeff-----BEGIN PGP SIGNED MESSAGE-----\r\n"
            "Hash: SHA256\r\n"
            "\r\n"
            "# release checksums\r\n"
            f"{h1}  alpha.bin\r\n"
            f"{h2} *sub/beta file.iso\r\n"
            f"MD5 (-leading-dash.txt) = {h3}\r\n"
            f"BLAKE2b (delta.dat) = {h4}\r\n"
            "-----BEGIN PGP SIGNATURE-----\r\n"
            "iQIzBAEBCAAdFiEEexample\r\n"
            "-----END PGP SIGNATURE-----\r\n"
        )
        parsed = parse_checksum_text(text, "/tmp/SHA256SUMS")
        self.assertFalse(parsed.is_bare)
        self.assertEqual(parsed.skipped_lines, 0)
        self.assertEqual(len(parsed.entries), 4)
        self.assertEqual(parsed.entries[0].filename, "alpha.bin")
        self.assertEqual(parsed.entries[0].algorithm, "sha256")
        self.assertEqual(parsed.entries[1].filename, "sub/beta file.iso")
        self.assertEqual(parsed.entries[2].filename, "-leading-dash.txt")
        self.assertEqual(parsed.entries[2].algorithm, "md5")
        self.assertEqual(parsed.entries[3].algorithm, "blake2b")
        self.assertEqual(parsed.entries[3].digest_size, 32)

    def test_gnu_escaped_filename(self) -> None:
        h = _sha256_bytes(b"x")
        parsed = parse_checksum_text(f"\\{h}  dir\\\\file.txt\n", "/tmp/SHA256SUMS")
        self.assertEqual(parsed.entries[0].filename, "dir\\file.txt")

    def test_bare_sidecar_and_target_inference(self) -> None:
        h = _sha256_bytes(b"iso")
        parsed = parse_checksum_text(f"  {h}  \n", "/tmp/ubuntu.iso.sha256")
        self.assertTrue(parsed.is_bare)
        self.assertEqual(parsed.entries[0].algorithm, "sha256")
        self.assertIsNone(parsed.entries[0].filename)
        self.assertEqual(infer_sidecar_target_name("/tmp/ubuntu.iso.sha256"), "ubuntu.iso")
        self.assertIsNone(infer_sidecar_target_name("/tmp/SHA256SUMS"))

    def test_inline_input_formats(self) -> None:
        h256 = _sha256_bytes(b"hello")
        hmd5 = hashlib.md5(b"hello").hexdigest()

        e1 = parse_inline_checksum(h256)
        self.assertEqual((e1.algorithm, e1.digest), ("sha256", h256))

        e2 = parse_inline_checksum(f"md5:{hmd5}")
        self.assertEqual((e2.algorithm, e2.digest), ("md5", hmd5))

        e3 = parse_inline_checksum(f"{h256}  hello.txt")
        self.assertEqual((e3.algorithm, e3.digest, e3.filename), ("sha256", h256, "hello.txt"))

        e4 = parse_inline_checksum(f"SHA256 (hello.txt) = {h256}")
        self.assertEqual((e4.algorithm, e4.digest, e4.filename), ("sha256", h256, "hello.txt"))

        with self.assertRaises(OperationError):
            parse_inline_checksum("not-a-valid-checksum")

    def test_path_traversal_and_symlink_escape_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as outer:
            base = os.path.join(outer, "dir")
            os.mkdir(base)
            outside = os.path.join(outer, "secret.txt")
            with open(outside, "wb") as f:
                f.write(b"secret")
            escape_link = os.path.join(base, "escape.txt")
            os.symlink(outside, escape_link)

            for bad in ("/etc/passwd", "../secret.txt", "a/../../secret.txt", "", "a\x00b", "escape.txt"):
                with self.assertRaises(UnsafePathError, msg=f"Should reject {bad!r}"):
                    resolve_safe_entry_path(base, bad)

            inside_sub = os.path.join(base, "sub")
            os.mkdir(inside_sub)
            rel, abs_path = resolve_safe_entry_path(base, "./sub/ok.txt")
            self.assertEqual(rel, "sub/ok.txt")
            self.assertTrue(abs_path.endswith("/sub/ok.txt"))


class HardeningTests(unittest.TestCase):
    def test_fifo_does_not_block(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fifo = os.path.join(tmp, "stall.pipe")
            os.mkfifo(fifo)
            budget = Budget.start(timeout_sec=5)
            with self.assertRaises(NotRegularFileError):
                hash_file(fifo, "sha256", budget)

    def test_directory_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            budget = Budget.start(timeout_sec=5)
            with self.assertRaises(NotRegularFileError):
                hash_file(tmp, "sha256", budget)

    def test_binary_and_oversized_checksum_file_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            binary = os.path.join(tmp, "bin.dat")
            with open(binary, "wb") as f:
                f.write(b"abc\x00def")
            budget = Budget.start(timeout_sec=5)
            with self.assertRaises(OperationError):
                read_small_text_file(binary, budget)

            big = os.path.join(tmp, "big.txt")
            with open(big, "wb") as f:
                f.write(b"a" * (1024 * 1024 + 10))
            with self.assertRaises(OperationError):
                read_small_text_file(big, budget)

    def test_max_total_bytes_enforced(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            f1 = os.path.join(tmp, "two_mb.bin")
            with open(f1, "wb") as f:
                f.write(b"x" * (2 * 1024 * 1024))
            budget = Budget.start(timeout_sec=5, max_total_mib=1)
            with self.assertRaises(OperationError):
                hash_file(f1, "sha256", budget)

    def test_expired_deadline_raises(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            f1 = os.path.join(tmp, "small.txt")
            with open(f1, "wb") as f:
                f.write(b"hello")
            budget = Budget.start(timeout_sec=-0.1)
            with self.assertRaises(DeadlineExceeded):
                hash_file(f1, "sha256", budget)

    def test_sanitize_display_strips_control_and_bidi(self) -> None:
        hostile = "evil\nfake - OK\u202e\x07.bin"
        cleaned = sanitize_display(hostile)
        self.assertNotIn("\n", cleaned)
        self.assertNotIn("\u202e", cleaned)
        self.assertNotIn("\x07", cleaned)


class ActionsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="flea-checksum-test-")
        self.desktop = RecordingDesktop()
        self.progress: list[tuple[int, int, str]] = []

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _emit(self, done: int, total: int, msg: str) -> None:
        self.progress.append((done, total, msg))

    def _write(self, rel: str, content: bytes) -> str:
        path = os.path.join(self.tmp, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(content)
        return path

    def test_mode1_calculate_single_and_multiple(self) -> None:
        a = self._write("a.txt", b"test")
        b = self._write("b.txt", b"hello")
        expected_a = _sha256_bytes(b"test")
        expected_b = _sha256_bytes(b"hello")

        res = run_calculate([a], PluginSettings(), self._emit, self.desktop)
        self.assertTrue(res.ok)
        self.assertIn(expected_a, res.message)
        self.assertIn("(copied)", res.message)
        self.assertEqual(self.desktop.copied[-1], expected_a)
        self.assertEqual(self.desktop.notifications[-1][2], "normal")

        res2 = run_calculate([a, b], PluginSettings(), self._emit, self.desktop)
        self.assertTrue(res2.ok)
        self.assertEqual(
            self.desktop.copied[-1],
            f"{expected_a}  a.txt\n{expected_b}  b.txt",
        )

    def test_mode1_max_targets_cap(self) -> None:
        files = [self._write(f"f{i}.txt", b"x") for i in range(3)]
        with self.assertRaises(OperationError):
            run_calculate(files, PluginSettings(max_targets=2), self._emit, self.desktop)

    def test_mode2_target_plus_checksum_file(self) -> None:
        iso = self._write("distro.iso", b"iso-data")
        other = self._write("other.iso", b"other-data")
        sums = self._write(
            "SHA256SUMS",
            (
                f"{_sha256_bytes(b'iso-data')}  distro.iso\n"
                f"{_sha256_bytes(b'absent')}  absent.iso\n"
            ).encode(),
        )

        # Target + SHA256SUMS -> Mode 2 checks only distro.iso
        res = run_verify_file([iso, sums], PluginSettings(), self._emit, self.desktop)
        self.assertTrue(res.ok)
        self.assertEqual(res.message, "distro.iso - OK")
        self.assertEqual(self.desktop.notifications[-1][1], ["distro.iso - OK"])

        # Unlisted target -> NOT LISTED failure
        res_unlisted = run_verify_file([other, sums], PluginSettings(), self._emit, self.desktop)
        self.assertFalse(res_unlisted.ok)
        self.assertIn("NOT LISTED", res_unlisted.message)
        self.assertEqual(self.desktop.notifications[-1][2], "critical")

    def test_mode2_target_plus_bare_sidecar_and_bare_target_disambiguation(self) -> None:
        iso = self._write("release.iso", b"release")
        sidecar = self._write("release.iso.sha256", f"{_sha256_bytes(b'release')}\n".encode())

        res = run_verify_file([iso, sidecar], PluginSettings(), self._emit, self.desktop)
        self.assertTrue(res.ok)
        self.assertEqual(res.message, "release.iso - OK")

        # Edge case: target file itself contains a 64-char hex string and is listed in SHA256SUMS.
        token_bytes = (b"a" * 64) + b"\n"
        token_file = self._write("commit.txt", token_bytes)
        sums = self._write("SHA256SUMS", f"{_sha256_bytes(token_bytes)}  commit.txt\n".encode())
        res2 = run_verify_file([token_file, sums], PluginSettings(), self._emit, self.desktop)
        self.assertTrue(res2.ok)
        self.assertEqual(res2.message, "commit.txt - OK")

    def test_mode3_checksum_file_partial_missing_and_all_missing(self) -> None:
        self._write("present.tar.gz", b"good")
        lines = [f"{_sha256_bytes(b'good')}  present.tar.gz"]
        for i in range(12):
            lines.append(f"{_sha256_bytes(b'x')}  absent_{i}.tar.gz")
        sums = self._write("SHA256SUMS", ("\n".join(lines) + "\n").encode())

        # ignoreMissing=True (default): OK with "(12 not present)"
        res = run_verify_file([sums], PluginSettings(ignore_missing=True), self._emit, self.desktop)
        self.assertTrue(res.ok)
        self.assertEqual(res.message, "present.tar.gz - OK (12 not present)")
        self.assertEqual(self.desktop.notifications[-1][2], "normal")
        self.assertIn("(12 not present)", self.desktop.notifications[-1][1])

        # ignoreMissing=False: missing entries cause failure
        res_strict = run_verify_file(
            [sums], PluginSettings(ignore_missing=False), self._emit, self.desktop
        )
        self.assertFalse(res_strict.ok)
        self.assertIn("MISSING", res_strict.message)
        self.assertEqual(self.desktop.notifications[-1][2], "critical")

        # Zero present files -> NEVER false OK even with ignoreMissing=True
        all_missing = self._write(
            "EMPTY_MATCH.sha256",
            f"{_sha256_bytes(b'nope')}  missing1.bin\n{_sha256_bytes(b'nope')}  missing2.bin\n".encode(),
        )
        res_none = run_verify_file(
            [all_missing], PluginSettings(ignore_missing=True), self._emit, self.desktop
        )
        self.assertFalse(res_none.ok)
        self.assertIn("No listed files found", res_none.message)
        self.assertIn("2 not present", res_none.message)

    def test_mode3_bare_sidecar_alone_and_mismatch_and_traversal(self) -> None:
        self._write("app.bin", b"actual-bytes")
        sidecar = self._write("app.bin.sha256", f"{_sha256_bytes(b'actual-bytes')}\n".encode())
        res = run_verify_file([sidecar], PluginSettings(), self._emit, self.desktop)
        self.assertTrue(res.ok)
        self.assertEqual(res.message, "app.bin - OK")

        # Tampered manifest with mismatch + traversal
        bad_sums = self._write(
            "BADSUMS",
            (
                f"{_sha256_bytes(b'wrong')}  app.bin\n"
                f"{_sha256_bytes(b'x')}  ../escape.txt\n"
            ).encode(),
        )
        res_bad = run_verify_file([bad_sums], PluginSettings(), self._emit, self.desktop)
        self.assertFalse(res_bad.ok)
        self.assertEqual(self.desktop.notifications[-1][2], "critical")
        joined = "\n".join(self.desktop.notifications[-1][1])
        self.assertIn("REJECTED", joined)
        self.assertIn("app.bin - FAILED", joined)

    def test_verify_input_hex_and_cross_directory_checksum_file(self) -> None:
        target = self._write("downloads/tool.tar.gz", b"tool-content")
        other_dir_sums = self._write(
            "checksums/SHA256SUMS",
            f"{_sha256_bytes(b'tool-content')}  tool.tar.gz\n".encode(),
        )

        # Direct hex digest
        res_hex = run_verify_input(
            [target], _sha256_bytes(b"tool-content"), PluginSettings(), self._emit, self.desktop
        )
        self.assertTrue(res_hex.ok)
        self.assertEqual(res_hex.message, "tool.tar.gz - OK")

        # Cross-directory checksum file path
        res_path = run_verify_input(
            [target], other_dir_sums, PluginSettings(), self._emit, self.desktop
        )
        self.assertTrue(res_path.ok)
        self.assertEqual(res_path.message, "tool.tar.gz - OK")

        # Mismatched hex digest
        res_fail = run_verify_input(
            [target], "0" * 64, PluginSettings(), self._emit, self.desktop
        )
        self.assertFalse(res_fail.ok)
        self.assertEqual(res_fail.message, "tool.tar.gz - FAILED")

    def test_verify_file_on_large_apk_autofinds_companion_or_gives_clear_error(self) -> None:
        # > 1 MiB binary file (like an .apk) should NEVER say "Checksum file is too large"
        payload = b"PK\x03\x04" + (b"\x00" * (1024 * 1024 + 64))
        apk = self._write("sample-app-1.0.0.apk", payload)
        expected = _sha256_bytes(payload)

        # With no checksum file in folder -> clear non-checksum error
        with self.assertRaises(OperationError) as ctx:
            run_verify_file([apk], PluginSettings(), self._emit, self.desktop)
        self.assertIn("not a checksum file", str(ctx.exception))
        self.assertNotIn("too large", str(ctx.exception))

        # Add "checksums (1).txt" in same folder -> auto-finds and verifies!
        self._write("checksums (1).txt", f"{expected}  sample-app-1.0.0.apk\n".encode())
        res = run_verify_file([apk], PluginSettings(), self._emit, self.desktop)
        self.assertTrue(res.ok)
        self.assertEqual(res.message, "sample-app-1.0.0.apk - OK")
        self.assertIn("via checksums (1).txt", self.desktop.notifications[-1][1])

        # With autoFindChecksumFile=False -> does not scan folder
        with self.assertRaises(OperationError) as ctx_off:
            run_verify_file(
                [apk], PluginSettings(auto_find_checksum_file=False), self._emit, self.desktop
            )
        self.assertIn("not a checksum file", str(ctx_off.exception))

        # Second matching checksum file in same folder -> asks user to disambiguate
        self._write("SHA256SUMS", f"{expected}  sample-app-1.0.0.apk\n".encode())
        with self.assertRaises(OperationError) as ctx_multi:
            run_verify_file([apk], PluginSettings(), self._emit, self.desktop)
        self.assertIn("Multiple checksum files match", str(ctx_multi.exception))

    def test_verify_file_autofinds_direct_sidecar_and_preserves_oversized_manifest_error(self) -> None:
        payload = b"APK" * (400 * 1024)  # > 1 MiB
        apk = self._write("app.apk", payload)
        self._write("app.apk.sha256", f"{_sha256_bytes(payload)}\n".encode())

        res = run_verify_file([apk], PluginSettings(), self._emit, self.desktop)
        self.assertTrue(res.ok)
        self.assertEqual(res.message, "app.apk - OK")
        self.assertIn("via app.apk.sha256", self.desktop.notifications[-1][1])

        # Genuine oversized checksum file still reports size cap accurately
        huge_sums = self._write("SHA256SUMS", b"a" * (1024 * 1024 + 10))
        with self.assertRaises(OperationError) as ctx:
            run_verify_file([huge_sums], PluginSettings(), self._emit, self.desktop)
        self.assertIn("too large", str(ctx.exception))


class ProtocolSubprocessTests(unittest.TestCase):
    def test_entrypoint_under_flea_rlimits(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sample = os.path.join(tmp, "notes.txt")
            with open(sample, "wb") as f:
                f.write(b"test")
            expected = _sha256_bytes(b"test")
            sums = os.path.join(tmp, "SHA256SUMS")
            with open(sums, "wb") as f:
                f.write(f"{expected}  notes.txt\n".encode())

            requests = [
                {
                    "op": "hello",
                    "protocolVersion": 1,
                    "flea": "0.4.3",
                    "language": "en",
                    "decimal": ".",
                    "settings": {"notify": False, "copyToClipboard": False},
                    "kinds": ["menu-action"],
                },
                {
                    "op": "run",
                    "action": "calculate",
                    "paths": [sample],
                    "settings": {"notify": False, "copyToClipboard": False, "algorithm": "sha256"},
                },
                {
                    "op": "run",
                    "action": "verify-file",
                    "paths": [sums],
                    "settings": {"notify": False},
                },
                {
                    "op": "run",
                    "action": "verify-input",
                    "paths": [sample],
                    "settings": {"notify": False},
                    "input": {"checksum": "0" * 64},
                },
                {"op": "settings", "settings": {"algorithm": "sha512"}},
                {"op": "cancel"},
            ]
            stdin_payload = "".join(json.dumps(r) + "\n" for r in requests)

            cmd = [
                "prlimit",
                f"--as={512 * 1024 * 1024}",
                "--nofile=256",
                os.path.join(REPO_ROOT, "bin", "flea-checksum"),
            ]
            proc = subprocess.run(
                cmd,
                input=stdin_payload,
                text=True,
                capture_output=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertEqual(proc.stderr, "")

            replies = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
            self.assertEqual(replies[0], {"op": "ready", "protocolVersion": 1})

            done_msgs = [r for r in replies if r.get("op") == "done"]
            err_msgs = [r for r in replies if r.get("op") == "error"]
            self.assertEqual(len(done_msgs), 3)  # calculate, verify-file, settings
            self.assertIn(expected, done_msgs[0]["message"])
            self.assertEqual(done_msgs[1]["message"], "notes.txt - OK")
            self.assertEqual(len(err_msgs), 1)
            self.assertEqual(err_msgs[0]["message"], "notes.txt - FAILED")


if __name__ == "__main__":
    unittest.main()
