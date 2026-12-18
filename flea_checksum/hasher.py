"""Hardened regular-file opening, bounded text reading, and chunked hashing."""

from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import os
import signal
import stat
import threading
import time

from .errors import (
    DeadlineExceeded,
    NotRegularFileError,
    OperationError,
    UnsafePathError,
)

CHUNK_SIZE = 1024 * 1024  # 1 MiB
MAX_CHECKSUM_FILE_BYTES = 1024 * 1024  # 1 MiB
MAX_ZERO_STAT_READ_BYTES = 64 * 1024 * 1024  # Guard against /proc or virtual files


@dataclass
class Budget:
    deadline: float
    max_total_bytes: int | None = None
    bytes_read: int = 0

    @classmethod
    def start(cls, timeout_sec: float, max_total_mib: int = 0) -> "Budget":
        max_bytes = max_total_mib * 1024 * 1024 if max_total_mib > 0 else None
        return cls(
            deadline=time.monotonic() + float(timeout_sec),
            max_total_bytes=max_bytes,
        )

    def remaining(self) -> float:
        return max(0.0, self.deadline - time.monotonic())

    def check_deadline(self) -> None:
        if time.monotonic() >= self.deadline:
            raise DeadlineExceeded("Checksum request timed out.")

    def check_bytes(self, additional: int) -> None:
        if self.max_total_bytes is not None and (self.bytes_read + additional) > self.max_total_bytes:
            limit_mib = self.max_total_bytes // (1024 * 1024)
            raise OperationError(
                f"Total read size exceeded the {limit_mib} MiB limit."
            )


def _describe_mode(mode: int) -> str:
    if stat.S_ISDIR(mode):
        return "a folder"
    if stat.S_ISFIFO(mode):
        return "a named pipe (FIFO)"
    if stat.S_ISSOCK(mode):
        return "a socket"
    if stat.S_ISCHR(mode) or stat.S_ISBLK(mode):
        return "a device file"
    return "not a regular file"


@contextmanager
def _alarm_guard(budget: Budget):
    """Arm SIGALRM for remaining budget on the main thread to break interruptible stalls."""
    budget.check_deadline()
    if threading.current_thread() is not threading.main_thread():
        yield
        return

    def _on_alarm(_signum, _frame):
        raise DeadlineExceeded("Checksum request timed out.")

    remaining = max(0.05, budget.remaining())
    previous = signal.getsignal(signal.SIGALRM)
    signal.signal(signal.SIGALRM, _on_alarm)
    signal.setitimer(signal.ITIMER_REAL, remaining)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0.0)
        signal.signal(signal.SIGALRM, previous)


def open_regular_file(path: str, *, base_dir: str | None = None) -> tuple[int, os.stat_result]:
    """Safely open a regular file with O_NONBLOCK to avoid FIFO/device stalls."""
    if not isinstance(path, str) or not path or "\x00" in path or not os.path.isabs(path):
        raise OperationError("Expected an absolute file path.")

    real_base = os.path.realpath(base_dir) if base_dir is not None else None
    if real_base is not None:
        real_path = os.path.realpath(path)
        try:
            common = os.path.commonpath([real_base, real_path])
        except ValueError as err:
            raise UnsafePathError("Path escapes checksum file directory.") from err
        if common != real_base or real_path == real_base:
            raise UnsafePathError("Path escapes checksum file directory.")

    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            kind = _describe_mode(st.st_mode)
            raise NotRegularFileError(f"Skipped non-regular file ({kind}).")

        if real_base is not None:
            # Re-check canonical target identity against opened fd to close TOCTOU window.
            real_path = os.path.realpath(path)
            if os.path.commonpath([real_base, real_path]) != real_base or real_path == real_base:
                raise UnsafePathError("Path escapes checksum file directory.")
            real_st = os.stat(real_path)
            if (real_st.st_dev, real_st.st_ino) != (st.st_dev, st.st_ino):
                raise UnsafePathError("File changed while opening.")
        return fd, st
    except BaseException:
        os.close(fd)
        raise


def _make_hasher(algorithm: str, digest_size: int | None = None):
    if algorithm == "blake2b":
        size = digest_size if digest_size is not None else 64
        return hashlib.blake2b(digest_size=size)
    if algorithm == "blake2s":
        size = digest_size if digest_size is not None else 32
        return hashlib.blake2s(digest_size=size)
    try:
        return hashlib.new(algorithm)
    except ValueError as err:
        raise OperationError(f"Unsupported hash algorithm: {algorithm}") from err


def hash_file(
    path: str,
    algorithm: str,
    budget: Budget,
    *,
    digest_size: int | None = None,
    base_dir: str | None = None,
) -> str:
    """Compute hex digest of a regular file in bounded chunks under a soft deadline."""
    budget.check_deadline()
    hasher = _make_hasher(algorithm, digest_size=digest_size)

    with _alarm_guard(budget):
        fd, st = open_regular_file(path, base_dir=base_dir)
        try:
            if st.st_size > 0:
                budget.check_bytes(st.st_size)
            file_read = 0
            while True:
                budget.check_deadline()
                chunk = os.read(fd, CHUNK_SIZE)
                if not chunk:
                    break
                n = len(chunk)
                budget.check_bytes(n)
                budget.bytes_read += n
                file_read += n
                if st.st_size == 0 and file_read > MAX_ZERO_STAT_READ_BYTES:
                    raise OperationError("Aborted reading unbounded virtual file.")
                hasher.update(chunk)
        finally:
            os.close(fd)

    return hasher.hexdigest()


def read_small_text_file(
    path: str,
    budget: Budget,
    *,
    max_bytes: int = MAX_CHECKSUM_FILE_BYTES,
) -> str:
    """Read a small UTF-8 regular text file safely (for checksum manifests)."""
    budget.check_deadline()
    with _alarm_guard(budget):
        fd, st = open_regular_file(path)
        try:
            if st.st_size > max_bytes:
                raise OperationError(
                    f"Checksum file is too large (limit is {max_bytes // 1024} KiB)."
                )
            chunks = []
            total = 0
            while True:
                budget.check_deadline()
                chunk = os.read(fd, min(65536, max_bytes - total + 1))
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise OperationError(
                        f"Checksum file is too large (limit is {max_bytes // 1024} KiB)."
                    )
                chunks.append(chunk)
        finally:
            os.close(fd)

    data = b"".join(chunks)
    if not data:
        raise OperationError("Checksum file is empty.")
    if b"\x00" in data:
        raise OperationError("File appears to be binary, not a checksum file.")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as err:
        raise OperationError("Checksum file is not valid UTF-8 text.") from err
