"""Desktop notification (notify-send) and Wayland clipboard (wl-copy) helpers."""

import shutil
import subprocess

from .errors import sanitize_display

MAX_NOTIFY_LINES = 15
DEFAULT_EXEC_TIMEOUT = 2.0


class DesktopBridge:
    """Thin wrapper around notify-send and wl-copy (injectable for tests)."""

    def __init__(
        self,
        *,
        notify_bin: str | None = None,
        copy_bin: str | None = None,
        timeout: float = DEFAULT_EXEC_TIMEOUT,
    ) -> None:
        self._notify_bin = notify_bin
        self._copy_bin = copy_bin
        self._timeout = timeout

    def copy(self, text: str) -> bool:
        """Copy text to the Wayland clipboard in a detached session."""
        binary = self._copy_bin or shutil.which("wl-copy")
        if not binary or not text:
            return False
        try:
            proc = subprocess.Popen(
                [binary],
                stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
                close_fds=True,
            )
            assert proc.stdin is not None
            try:
                proc.stdin.write(text.encode("utf-8"))
                proc.stdin.close()
            except BrokenPipeError:
                pass
            rc = proc.wait(timeout=self._timeout)
            return rc == 0
        except (OSError, subprocess.TimeoutExpired):
            return False

    def notify(self, title: str, lines: list[str], *, urgency: str = "normal") -> bool:
        """Send a sanitized desktop notification via notify-send."""
        binary = self._notify_bin or shutil.which("notify-send")
        if not binary:
            return False
        if urgency not in ("low", "normal", "critical"):
            urgency = "normal"

        clean_title = sanitize_display(title, max_chars=120) or "Checksum"
        clean_lines = [sanitize_display(line, max_chars=220) for line in lines if line]
        if len(clean_lines) > MAX_NOTIFY_LINES:
            extra = len(clean_lines) - MAX_NOTIFY_LINES
            clean_lines = clean_lines[:MAX_NOTIFY_LINES] + [f"…and {extra} more"]
        body = "\n".join(clean_lines) if clean_lines else clean_title

        try:
            proc = subprocess.run(
                [
                    binary,
                    "--app-name=Flea Checksum",
                    f"--urgency={urgency}",
                    "--",
                    clean_title,
                    body,
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=self._timeout,
                check=False,
            )
            return proc.returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            return False
