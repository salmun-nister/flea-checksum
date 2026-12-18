"""Flea plugin protocol v1 JSON-lines server loop."""

import json
import sys
from typing import BinaryIO, TextIO

from .actions import run_calculate, run_verify_file, run_verify_input
from .desktop import DesktopBridge
from .errors import OperationError, sanitize_display
from .settings import PluginSettings

PROTOCOL_VERSION = 1
MAX_MESSAGE_BYTES = 65536
MAX_REPLY_TEXT_BYTES = 4000


def _bound_utf8(text: str, max_bytes: int = MAX_REPLY_TEXT_BYTES) -> str:
    clean = sanitize_display(text, max_chars=max_bytes)
    encoded = clean.encode("utf-8")
    if len(encoded) <= max_bytes:
        return clean
    truncated = encoded[: max_bytes - 3].decode("utf-8", errors="ignore").rstrip()
    return truncated + "…"


class ProtocolServer:
    def __init__(
        self,
        *,
        stdin: BinaryIO | None = None,
        stdout: TextIO | None = None,
        desktop: DesktopBridge | None = None,
    ) -> None:
        self._stdin = stdin if stdin is not None else sys.stdin.buffer
        self._stdout = stdout if stdout is not None else sys.stdout
        self._desktop = desktop if desktop is not None else DesktopBridge()
        self._settings = PluginSettings()

    def _send(self, payload: dict) -> None:
        line = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
        self._stdout.write(line + "\n")
        self._stdout.flush()

    def _emit_progress(self, done: int, total: int, message: str) -> None:
        self._send(
            {
                "op": "progress",
                "done": int(done),
                "total": int(total),
                "message": _bound_utf8(message, 512),
            }
        )

    def handle_request(self, request: object) -> bool:
        """Process one decoded JSON request. Return False to stop serving."""
        if not isinstance(request, dict):
            self._send({"op": "error", "message": "Malformed plugin request."})
            return True

        op = request.get("op")
        if op == "cancel":
            return False

        if op == "hello":
            if "settings" in request:
                self._settings = PluginSettings.from_dict(request.get("settings"))
            self._send({"op": "ready", "protocolVersion": PROTOCOL_VERSION})
            return True

        if op == "settings":
            self._settings = PluginSettings.from_dict(request.get("settings"))
            self._send({"op": "done"})
            return True

        if op == "run":
            self._handle_run(request)
            return True

        self._send({"op": "error", "message": "Unsupported plugin operation."})
        return True

    def _handle_run(self, request: dict) -> None:
        action = request.get("action")
        paths = request.get("paths", [])
        raw_settings = request.get("settings")
        settings = (
            PluginSettings.from_dict(raw_settings)
            if isinstance(raw_settings, dict) and raw_settings
            else self._settings
        )

        try:
            if action == "calculate":
                result = run_calculate(paths, settings, self._emit_progress, self._desktop)
            elif action == "verify-file":
                result = run_verify_file(paths, settings, self._emit_progress, self._desktop)
            elif action == "verify-input":
                input_obj = request.get("input")
                raw_value = (
                    input_obj.get("checksum", "") if isinstance(input_obj, dict) else ""
                )
                result = run_verify_input(
                    paths, raw_value, settings, self._emit_progress, self._desktop
                )
            else:
                self._send({"op": "error", "message": "Unsupported action."})
                return
        except (OperationError, OSError, ValueError, TypeError) as err:
            self._send({"op": "error", "message": _bound_utf8(str(err))})
            return

        if result.ok:
            self._send({"op": "done", "message": _bound_utf8(result.message)})
        else:
            self._send({"op": "error", "message": _bound_utf8(result.message)})

    def serve(self) -> int:
        while True:
            raw_line = self._stdin.readline(MAX_MESSAGE_BYTES + 2)
            if not raw_line:
                return 0
            if len(raw_line) > MAX_MESSAGE_BYTES:
                self._send({"op": "error", "message": "Plugin request exceeded size limit."})
                return 1
            try:
                request = json.loads(raw_line.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._send({"op": "error", "message": "Invalid JSON request."})
                continue
            if not self.handle_request(request):
                return 0
