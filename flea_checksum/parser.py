"""Checksum file and inline input parser with path safety checks."""

from dataclasses import dataclass
import os
import re

from .errors import OperationError, UnsafePathError

SUPPORTED_ALGORITHMS = (
    "md5",
    "sha1",
    "sha224",
    "sha256",
    "sha384",
    "sha512",
    "blake2s",
    "blake2b",
)

ALGORITHM_LABELS = {
    "md5": "MD5",
    "sha1": "SHA-1",
    "sha224": "SHA-224",
    "sha256": "SHA-256",
    "sha384": "SHA-384",
    "sha512": "SHA-512",
    "blake2s": "BLAKE2s",
    "blake2b": "BLAKE2b",
}

FIXED_HEX_LENGTHS = {
    "md5": 32,
    "sha1": 40,
    "sha224": 56,
    "sha256": 64,
    "sha384": 96,
    "sha512": 128,
}

HEX_LENGTH_TO_ALGO = {
    32: "md5",
    40: "sha1",
    56: "sha224",
    64: "sha256",
    96: "sha384",
    128: "sha512",
}

TAG_ALIASES = {
    "md5": "md5",
    "sha1": "sha1",
    "sha-1": "sha1",
    "sha224": "sha224",
    "sha-224": "sha224",
    "sha256": "sha256",
    "sha-256": "sha256",
    "sha384": "sha384",
    "sha-384": "sha384",
    "sha512": "sha512",
    "sha-512": "sha512",
    "blake2b": "blake2b",
    "b2": "blake2b",
    "blake2s": "blake2s",
    "b2s": "blake2s",
}

# Suffixes stripped to infer sidecar target filename (longest first).
SIDECAR_SUFFIXES = (
    (".sha256sums", "sha256"),
    (".sha256sum", "sha256"),
    (".sha256", "sha256"),
    (".sha512sums", "sha512"),
    (".sha512sum", "sha512"),
    (".sha512", "sha512"),
    (".sha384sums", "sha384"),
    (".sha384sum", "sha384"),
    (".sha384", "sha384"),
    (".sha224sums", "sha224"),
    (".sha224sum", "sha224"),
    (".sha224", "sha224"),
    (".sha1sums", "sha1"),
    (".sha1sum", "sha1"),
    (".sha1", "sha1"),
    (".md5sums", "md5"),
    (".md5sum", "md5"),
    (".md5", "md5"),
    (".blake2b", "blake2b"),
    (".b2sums", "blake2b"),
    (".b2sum", "blake2b"),
    (".b2", "blake2b"),
    (".blake2s", "blake2s"),
    (".b2s", "blake2s"),
)

BASENAME_HINTS = (
    ("sha256", "sha256"),
    ("sha-256", "sha256"),
    ("sha512", "sha512"),
    ("sha-512", "sha512"),
    ("sha384", "sha384"),
    ("sha-384", "sha384"),
    ("sha224", "sha224"),
    ("sha-224", "sha224"),
    ("sha1", "sha1"),
    ("sha-1", "sha1"),
    ("md5", "md5"),
    ("blake2b", "blake2b"),
    ("b2sum", "blake2b"),
    ("blake2s", "blake2s"),
)

MAX_CHECKSUM_LINES = 2000

_BSD_RE = re.compile(
    r"^(\\)?(MD5|SHA-?1|SHA-?224|SHA-?256|SHA-?384|SHA-?512|BLAKE2[bs])\s*\((.+)\)\s*=\s*([0-9a-fA-F]{2,128})\s*$"
)
_GNU_RE = re.compile(
    r"^(\\)?([0-9a-fA-F]{32,128})(?:( [ *])|([ \t]+))(.+)$"
)
_BARE_HEX_RE = re.compile(r"^([0-9a-fA-F]{32,128})$")
_PREFIXED_HEX_RE = re.compile(
    r"^(md5|sha-?1|sha-?224|sha-?256|sha-?384|sha-?512|blake2[bs]|b2s?)\s*:\s*([0-9a-fA-F]{2,128})$",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class ChecksumEntry:
    algorithm: str
    digest: str
    filename: str | None
    line_no: int
    digest_size: int | None = None


@dataclass(frozen=True)
class ParsedChecksumFile:
    path: str
    entries: list[ChecksumEntry]
    skipped_lines: int
    is_bare: bool


def algorithm_label(algorithm: str) -> str:
    return ALGORITHM_LABELS.get(algorithm, algorithm.upper())


CHECKSUM_NAME_TOKENS = (
    "checksum",
    "shasum",
    "sha256",
    "sha512",
    "sha384",
    "sha224",
    "sha1",
    "md5",
    "b2sum",
    "blake2",
    "sums",
    "digest",
    "hashes",
)


def detect_algorithm_from_filename(path: str) -> str | None:
    name = os.path.basename(path).lower()
    for suffix, algo in SIDECAR_SUFFIXES:
        if name.endswith(suffix):
            return algo
    for token, algo in BASENAME_HINTS:
        if token in name:
            return algo
    return None


def is_likely_checksum_filename(path: str) -> bool:
    """Return True if the filename looks like a checksum manifest or sidecar."""
    name = os.path.basename(path).lower()
    for suffix, _ in SIDECAR_SUFFIXES:
        if name.endswith(suffix):
            return True
    if name.endswith((".asc", ".sig", ".gpg")):
        return False
    return any(token in name for token in CHECKSUM_NAME_TOKENS)


def infer_sidecar_target_name(checksum_path: str) -> str | None:
    name = os.path.basename(checksum_path)
    lower = name.lower()
    for suffix, _ in SIDECAR_SUFFIXES:
        if lower.endswith(suffix):
            stem = name[: -len(suffix)]
            if stem and stem not in (".", "..") and not stem.startswith("/"):
                return stem
            return None
    return None


def _unescape_gnu_filename(filename: str) -> str:
    """Unescape GNU coreutils backslash-escaped filenames."""
    out = []
    i = 0
    length = len(filename)
    while i < length:
        ch = filename[i]
        if ch == "\\" and i + 1 < length:
            nxt = filename[i + 1]
            if nxt == "\\":
                out.append("\\")
                i += 2
                continue
            if nxt == "n":
                out.append("\n")
                i += 2
                continue
            if nxt == "r":
                out.append("\r")
                i += 2
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def resolve_algorithm(
    hex_digest: str,
    explicit_tag: str | None = None,
    filename_hint: str | None = None,
    default_algo: str = "sha256",
) -> tuple[str, int | None]:
    digest = hex_digest.lower()
    n = len(digest)
    if n < 2 or n % 2 != 0 or any(c not in "0123456789abcdef" for c in digest):
        raise OperationError("Invalid hexadecimal checksum digest.")

    if explicit_tag:
        algo = TAG_ALIASES.get(explicit_tag.lower())
        if not algo:
            raise OperationError(f"Unsupported checksum algorithm: {explicit_tag}")
        return _validate_algo_length(algo, n)

    if filename_hint:
        try:
            return _validate_algo_length(filename_hint, n)
        except OperationError:
            pass

    if n == 128 and default_algo == "blake2b":
        return "blake2b", 64
    if n == 64 and default_algo == "blake2s":
        return "blake2s", 32

    algo = HEX_LENGTH_TO_ALGO.get(n)
    if not algo:
        raise OperationError(
            f"Unsupported checksum length ({n} hex characters)."
        )
    return algo, None


def _validate_algo_length(algo: str, hex_len: int) -> tuple[str, int | None]:
    if algo == "blake2b":
        byte_len = hex_len // 2
        if 1 <= byte_len <= 64:
            return "blake2b", byte_len
        raise OperationError(
            f"Invalid BLAKE2b digest length ({hex_len} hex characters)."
        )
    if algo == "blake2s":
        byte_len = hex_len // 2
        if 1 <= byte_len <= 32:
            return "blake2s", byte_len
        raise OperationError(
            f"Invalid BLAKE2s digest length ({hex_len} hex characters)."
        )
    expected_len = FIXED_HEX_LENGTHS.get(algo)
    if expected_len is None:
        raise OperationError(f"Unsupported checksum algorithm: {algo}")
    if hex_len != expected_len:
        raise OperationError(
            f"{algorithm_label(algo)} expects {expected_len} hex characters, got {hex_len}."
        )
    return algo, None


def _parse_structured_line(
    line: str,
    line_no: int,
    filename_hint: str | None,
    default_algo: str,
) -> ChecksumEntry | None:
    bsd_match = _BSD_RE.match(line)
    if bsd_match:
        escaped, tag, raw_name, raw_hex = bsd_match.groups()
        algo, digest_size = resolve_algorithm(
            raw_hex,
            explicit_tag=tag,
            filename_hint=filename_hint,
            default_algo=default_algo,
        )
        name = _unescape_gnu_filename(raw_name) if escaped else raw_name
        return ChecksumEntry(
            algorithm=algo,
            digest=raw_hex.lower(),
            filename=name,
            line_no=line_no,
            digest_size=digest_size,
        )

    gnu_match = _GNU_RE.match(line)
    if gnu_match:
        escaped, raw_hex, _std_sep, _ws_sep, raw_name = gnu_match.groups()
        try:
            algo, digest_size = resolve_algorithm(
                raw_hex,
                filename_hint=filename_hint,
                default_algo=default_algo,
            )
        except OperationError:
            return None
        name = _unescape_gnu_filename(raw_name) if escaped else raw_name
        return ChecksumEntry(
            algorithm=algo,
            digest=raw_hex.lower(),
            filename=name,
            line_no=line_no,
            digest_size=digest_size,
        )

    return None


def parse_checksum_text(
    text: str,
    source_path: str,
    *,
    default_algo: str = "sha256",
    max_lines: int = MAX_CHECKSUM_LINES,
) -> ParsedChecksumFile:
    """Parse a checksum file's text into structured ChecksumEntry items."""
    if text.startswith("\ufeff"):
        text = text[1:]

    raw_lines = text.splitlines()
    if len(raw_lines) > max_lines:
        raise OperationError(
            f"Checksum file has too many lines ({len(raw_lines)} > {max_lines})."
        )

    filename_hint = detect_algorithm_from_filename(source_path)
    meaningful: list[tuple[int, str]] = []
    in_pgp_signature = False
    in_pgp_header = False
    for idx, line in enumerate(raw_lines, 1):
        stripped = line.strip()
        if stripped == "-----BEGIN PGP SIGNED MESSAGE-----":
            in_pgp_header = True
            continue
        if in_pgp_header:
            if not stripped:
                in_pgp_header = False
            continue
        if stripped == "-----BEGIN PGP SIGNATURE-----":
            in_pgp_signature = True
            continue
        if in_pgp_signature:
            if stripped == "-----END PGP SIGNATURE-----":
                in_pgp_signature = False
            continue
        if not stripped or stripped.startswith("#"):
            continue
        meaningful.append((idx, line.rstrip("\r\n")))

    if not meaningful:
        raise OperationError("Checksum file contains no checksum entries.")

    entries: list[ChecksumEntry] = []
    skipped = 0
    for line_no, line in meaningful:
        entry = _parse_structured_line(line, line_no, filename_hint, default_algo)
        if entry is not None:
            entries.append(entry)
        else:
            skipped += 1

    if entries:
        return ParsedChecksumFile(
            path=source_path,
            entries=entries,
            skipped_lines=skipped,
            is_bare=False,
        )

    # Single bare-hash sidecar file (e.g., foo.iso.sha256 containing only the hex digest).
    if len(meaningful) == 1:
        line_no, single = meaningful[0]
        trimmed = single.strip()
        prefixed = _PREFIXED_HEX_RE.match(trimmed)
        if prefixed:
            tag, raw_hex = prefixed.groups()
            algo, digest_size = resolve_algorithm(
                raw_hex,
                explicit_tag=tag,
                filename_hint=filename_hint,
                default_algo=default_algo,
            )
            return ParsedChecksumFile(
                path=source_path,
                entries=[
                    ChecksumEntry(
                        algorithm=algo,
                        digest=raw_hex.lower(),
                        filename=None,
                        line_no=line_no,
                        digest_size=digest_size,
                    )
                ],
                skipped_lines=0,
                is_bare=True,
            )
        bare = _BARE_HEX_RE.match(trimmed)
        if bare:
            raw_hex = bare.group(1)
            algo, digest_size = resolve_algorithm(
                raw_hex,
                filename_hint=filename_hint,
                default_algo=default_algo,
            )
            return ParsedChecksumFile(
                path=source_path,
                entries=[
                    ChecksumEntry(
                        algorithm=algo,
                        digest=raw_hex.lower(),
                        filename=None,
                        line_no=line_no,
                        digest_size=digest_size,
                    )
                ],
                skipped_lines=0,
                is_bare=True,
            )

    raise OperationError("Not a recognized checksum file.")


def parse_inline_checksum(raw_input: str, default_algo: str = "sha256") -> ChecksumEntry:
    """Parse a checksum pasted into Flea's native input card."""
    text = raw_input.strip()
    if not text:
        raise OperationError("Enter a checksum or checksum file path.")

    entry = _parse_structured_line(text, 1, None, default_algo)
    if entry is not None:
        return entry

    prefixed = _PREFIXED_HEX_RE.match(text)
    if prefixed:
        tag, raw_hex = prefixed.groups()
        algo, digest_size = resolve_algorithm(
            raw_hex,
            explicit_tag=tag,
            default_algo=default_algo,
        )
        return ChecksumEntry(
            algorithm=algo,
            digest=raw_hex.lower(),
            filename=None,
            line_no=1,
            digest_size=digest_size,
        )

    compact = text.replace(" ", "")
    bare = _BARE_HEX_RE.match(compact)
    if bare:
        raw_hex = bare.group(1)
        algo, digest_size = resolve_algorithm(
            raw_hex,
            default_algo=default_algo,
        )
        return ChecksumEntry(
            algorithm=algo,
            digest=raw_hex.lower(),
            filename=None,
            line_no=1,
            digest_size=digest_size,
        )

    raise OperationError(
        "Unrecognized checksum. Enter a valid hex digest, sum line, or existing checksum file path."
    )


def normalize_relative_entry(filename: str) -> str:
    """Validate and normalize a relative filename from a checksum manifest."""
    if not filename or "\x00" in filename:
        raise UnsafePathError("Empty or NUL filename in checksum file.")
    if filename.startswith("/") or filename.startswith("\\"):
        raise UnsafePathError("Absolute paths are not allowed in checksum files.")

    # Reject Windows-style backslash traversal or raw path separators mixed in.
    rel = filename
    while rel.startswith("./"):
        rel = rel[2:]
    if not rel or rel in (".", ".."):
        raise UnsafePathError("Invalid relative filename in checksum file.")

    parts = rel.split("/")
    for part in parts:
        if part == ".." or part == "":
            raise UnsafePathError("Path traversal is not allowed in checksum files.")

    return "/".join(parts)


def resolve_safe_entry_path(base_dir: str, entry_filename: str) -> tuple[str, str]:
    """Return (display_rel, absolute_path) guaranteed to stay within base_dir."""
    rel = normalize_relative_entry(entry_filename)
    real_base = os.path.realpath(base_dir)
    candidate = os.path.join(real_base, rel)
    real_candidate = os.path.realpath(candidate)

    try:
        common = os.path.commonpath([real_base, real_candidate])
    except ValueError as err:
        raise UnsafePathError("Path escapes checksum file directory.") from err

    if common != real_base or real_candidate == real_base:
        raise UnsafePathError("Path escapes checksum file directory.")

    return rel, candidate
