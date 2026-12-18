"""Core menu-action workflows: calculate, verify-file (Modes 2 & 3), verify-input."""

from dataclasses import dataclass
import hmac
import os
import stat
from typing import Callable

from .desktop import DesktopBridge
from .errors import (
    DeadlineExceeded,
    NotRegularFileError,
    OperationError,
    UnsafePathError,
    sanitize_display,
)
from .hasher import (
    MAX_CHECKSUM_FILE_BYTES,
    Budget,
    hash_file,
    read_small_text_file,
)
from .parser import (
    SIDECAR_SUFFIXES,
    ChecksumEntry,
    ParsedChecksumFile,
    algorithm_label,
    infer_sidecar_target_name,
    is_likely_checksum_filename,
    normalize_relative_entry,
    parse_checksum_text,
    parse_inline_checksum,
    resolve_safe_entry_path,
)
from .settings import PluginSettings

MAX_PROGRESS_MESSAGES = 128
MAX_SELECTION = 512
MAX_DIR_SCAN_ENTRIES = 2000
MAX_COMPANION_CANDIDATES = 16

ProgressFn = Callable[[int, int, str], None]


@dataclass(frozen=True)
class ActionResult:
    ok: bool
    message: str


@dataclass(frozen=True)
class VerifyOutcome:
    name: str
    status: str  # OK, FAILED, MISSING, NOT_LISTED, REJECTED, ERROR
    detail: str = ""

    def format_line(self) -> str:
        clean_name = sanitize_display(self.name, max_chars=160)
        if self.status == "OK":
            return f"{clean_name} - OK"
        if self.status == "FAILED":
            return f"{clean_name} - FAILED"
        if self.status == "MISSING":
            return f"{clean_name} - MISSING"
        if self.status == "NOT_LISTED":
            return f"{clean_name} - NOT LISTED"
        if self.status == "REJECTED":
            return f"{clean_name} - REJECTED ({sanitize_display(self.detail, 60)})"
        detail = sanitize_display(self.detail, 80)
        return f"{clean_name} - ERROR ({detail})" if detail else f"{clean_name} - ERROR"


class ThrottledProgress:
    """Emit at most 128 progress messages per Flea request."""

    def __init__(self, emit: ProgressFn, total: int) -> None:
        self._emit = emit
        self._total = max(1, total)
        self._step = max(1, (self._total + MAX_PROGRESS_MESSAGES - 1) // MAX_PROGRESS_MESSAGES)
        self._sent = 0

    def update(self, done: int, message: str) -> None:
        if self._sent >= MAX_PROGRESS_MESSAGES:
            return
        clamped_done = max(0, min(done, self._total))
        if clamped_done == self._total or clamped_done % self._step == 0:
            self._sent += 1
            self._emit(clamped_done, self._total, sanitize_display(message, 200))


def _validate_selection(paths: object) -> list[str]:
    if not isinstance(paths, list) or not paths or len(paths) > MAX_SELECTION:
        raise OperationError(f"Choose between 1 and {MAX_SELECTION} files.")
    validated: list[str] = []
    for item in paths:
        if not isinstance(item, str) or not item or "\x00" in item or not os.path.isabs(item):
            raise OperationError("Expected absolute file paths in selection.")
        validated.append(item)
    return validated


def run_calculate(
    paths: list[str],
    settings: PluginSettings,
    emit_progress: ProgressFn,
    desktop: DesktopBridge,
) -> ActionResult:
    selected = _validate_selection(paths)
    if len(selected) > settings.max_targets:
        raise OperationError(
            f"Selected {len(selected)} files, exceeding the max files limit ({settings.max_targets})."
        )

    algo = settings.algorithm
    label = algorithm_label(algo)
    budget = Budget.start(settings.timeout_sec, settings.max_total_mib)
    progress = ThrottledProgress(emit_progress, len(selected))

    computed: list[tuple[str, str]] = []
    try:
        for idx, path in enumerate(selected, 1):
            name = os.path.basename(path) or path
            digest = hash_file(path, algo, budget)
            computed.append((name, digest))
            progress.update(idx, f"Hashing {name}")
    except DeadlineExceeded:
        if settings.notify:
            lines = [f"{sanitize_display(n)} - {d[:16]}…" for n, d in computed]
            lines.insert(
                0,
                f"Timed out after {settings.timeout_sec}s ({len(computed)}/{len(selected)} hashed).",
            )
            desktop.notify(f"{label} Checksum Timed Out", lines, urgency="critical")
        raise OperationError(
            f"Timed out after {settings.timeout_sec}s (hashed {len(computed)} of {len(selected)} files)."
        )

    if len(computed) == 1:
        name, digest = computed[0]
        clipboard_text = digest
    else:
        clipboard_text = "\n".join(f"{digest}  {name}" for name, digest in computed)

    copied = desktop.copy(clipboard_text) if settings.copy_to_clipboard else False

    if settings.notify:
        title = f"{label} Checksum (copied)" if copied else f"{label} Checksum"
        if len(computed) == 1:
            name, digest = computed[0]
            body_lines = [sanitize_display(name, 160), digest]
        else:
            body_lines = [f"{digest[:16]}…  {sanitize_display(name, 140)}" for name, digest in computed]
        desktop.notify(title, body_lines, urgency="normal")

    if len(computed) == 1:
        name, digest = computed[0]
        suffix = " (copied)" if copied else ""
        return ActionResult(True, f"{digest}  {sanitize_display(name, 160)}{suffix}")

    suffix = " (copied)." if copied else "."
    return ActionResult(True, f"Calculated {len(computed)} {label} checksums{suffix}")


def _try_parse_checksum_file(
    path: str,
    settings: PluginSettings,
    budget: Budget,
) -> ParsedChecksumFile | None:
    """Return ParsedChecksumFile if path is a small valid checksum manifest, else None."""
    try:
        st = os.stat(path)
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode) or st.st_size == 0 or st.st_size > MAX_CHECKSUM_FILE_BYTES:
        return None

    try:
        text = read_small_text_file(path, budget, max_bytes=MAX_CHECKSUM_FILE_BYTES)
        parsed = parse_checksum_text(text, path, default_algo=settings.algorithm)
        # Avoid misclassifying a log/text file that happens to contain one stray hash line.
        if parsed.skipped_lines > 0 and len(parsed.entries) <= parsed.skipped_lines:
            return None
        return parsed
    except DeadlineExceeded:
        raise
    except OperationError:
        return None


def _find_companion_manifest(
    targets: list[str],
    settings: PluginSettings,
    budget: Budget,
) -> ParsedChecksumFile | None:
    """Look in the targets' shared folder for a sidecar or checksum manifest matching them."""
    dirs = {os.path.dirname(os.path.abspath(p)) for p in targets}
    if len(dirs) != 1:
        return None
    folder = next(iter(dirs))
    target_set = {os.path.realpath(p) for p in targets}
    target_bases = [os.path.basename(p) for p in targets]

    # 1. Direct sidecar for single target (e.g., app.apk.sha256).
    if len(targets) == 1:
        target_path = targets[0]
        for suffix, _ in SIDECAR_SUFFIXES:
            for candidate in (target_path + suffix, target_path + suffix.upper()):
                if os.path.realpath(candidate) in target_set:
                    continue
                if os.path.isfile(candidate):
                    parsed = _try_parse_checksum_file(candidate, settings, budget)
                    if parsed is not None:
                        return parsed

    # 2. Bounded scan of checksum-named regular files in the same folder.
    candidate_paths: list[str] = []
    try:
        with os.scandir(folder) as it:
            scanned = 0
            for entry in it:
                scanned += 1
                if scanned > MAX_DIR_SCAN_ENTRIES:
                    break
                budget.check_deadline()
                if entry.name.startswith("."):
                    continue
                if not is_likely_checksum_filename(entry.name):
                    continue
                if os.path.realpath(entry.path) in target_set:
                    continue
                try:
                    st = entry.stat(follow_symlinks=True)
                except OSError:
                    continue
                if not stat.S_ISREG(st.st_mode) or st.st_size == 0 or st.st_size > MAX_CHECKSUM_FILE_BYTES:
                    continue
                candidate_paths.append(entry.path)
                if len(candidate_paths) >= MAX_COMPANION_CANDIDATES:
                    break
    except OSError:
        return None

    candidate_paths.sort()
    matching_manifests: list[ParsedChecksumFile] = []
    for cand in candidate_paths:
        budget.check_deadline()
        parsed = _try_parse_checksum_file(cand, settings, budget)
        if parsed is None or parsed.is_bare:
            continue
        listed_bases = {
            os.path.basename(e.filename)
            for e in parsed.entries
            if e.filename is not None
        }
        if all(base in listed_bases for base in target_bases):
            matching_manifests.append(parsed)

    if len(matching_manifests) == 1:
        return matching_manifests[0]

    if len(matching_manifests) > 1:
        names = ", ".join(
            sanitize_display(os.path.basename(m.path), 60) for m in matching_manifests[:3]
        )
        raise OperationError(
            f"Multiple checksum files match ({names}). Select the target together with one checksum file."
        )

    return None


def run_verify_file(
    paths: list[str],
    settings: PluginSettings,
    emit_progress: ProgressFn,
    desktop: DesktopBridge,
) -> ActionResult:
    selected = _validate_selection(paths)
    budget = Budget.start(settings.timeout_sec, settings.max_total_mib)

    if len(selected) == 1:
        target = selected[0]
        parsed = _try_parse_checksum_file(target, settings, budget)
        if parsed is not None:
            # Mode 3: single checksum file as target.
            return _verify_manifests([parsed], settings, budget, emit_progress, desktop)

        # If the filename actually looks like a checksum file, surface the specific parse/size error.
        if is_likely_checksum_filename(target):
            text = read_small_text_file(target, budget, max_bytes=MAX_CHECKSUM_FILE_BYTES)
            parsed = parse_checksum_text(text, target, default_algo=settings.algorithm)
            return _verify_manifests([parsed], settings, budget, emit_progress, desktop)

        # Otherwise, the user selected a regular target file (e.g. .apk, .iso) rather than a checksum file.
        if settings.auto_find_checksum_file:
            companion = _find_companion_manifest([target], settings, budget)
            if companion is not None:
                return _verify_targets_against_manifest(
                    [target],
                    companion,
                    settings,
                    budget,
                    emit_progress,
                    desktop,
                    source_note=os.path.basename(companion.path),
                )

        name = sanitize_display(os.path.basename(target) or target, 120)
        if settings.auto_find_checksum_file:
            raise OperationError(
                f"{name} is not a checksum file, and no matching checksum file was found in this folder."
            )
        raise OperationError(
            f"{name} is not a checksum file. Select a checksum file, or select both files together."
        )

    # 2+ selected files: separate checksum manifests from target files.
    manifests: list[ParsedChecksumFile] = []
    targets: list[str] = []
    for path in selected:
        budget.check_deadline()
        parsed = _try_parse_checksum_file(path, settings, budget)
        if parsed is not None:
            manifests.append(parsed)
        else:
            targets.append(path)

    if not manifests:
        if settings.auto_find_checksum_file:
            companion = _find_companion_manifest(targets, settings, budget)
            if companion is not None:
                return _verify_targets_against_manifest(
                    targets,
                    companion,
                    settings,
                    budget,
                    emit_progress,
                    desktop,
                    source_note=os.path.basename(companion.path),
                )
        raise OperationError(
            "No checksum file selected, and no matching checksum file was found in this folder."
            if settings.auto_find_checksum_file
            else "No valid checksum file found in selection."
        )

    # If a bare-hash file is listed inside a structured manifest in the same selection,
    # treat the bare file as a target rather than a second manifest.
    structured = [m for m in manifests if not m.is_bare]
    if structured and any(m.is_bare for m in manifests):
        listed_names: set[str] = set()
        for m in structured:
            for e in m.entries:
                if e.filename:
                    listed_names.add(os.path.basename(e.filename))
        kept_manifests: list[ParsedChecksumFile] = []
        for m in manifests:
            if m.is_bare and os.path.basename(m.path) in listed_names:
                targets.append(m.path)
            else:
                kept_manifests.append(m)
        manifests = kept_manifests

    if not targets:
        # Mode 3: multiple checksum files selected together.
        return _verify_manifests(manifests, settings, budget, emit_progress, desktop)

    if len(manifests) == 1:
        # Mode 2: one checksum file + one or more target files.
        return _verify_targets_against_manifest(
            targets, manifests[0], settings, budget, emit_progress, desktop
        )

    raise OperationError(
        "Select either checksum file(s) alone, or one checksum file together with target file(s)."
    )


def run_verify_input(
    paths: list[str],
    raw_input: str,
    settings: PluginSettings,
    emit_progress: ProgressFn,
    desktop: DesktopBridge,
) -> ActionResult:
    selected = _validate_selection(paths)
    trimmed = raw_input.strip() if isinstance(raw_input, str) else ""
    if not trimmed:
        raise OperationError("Enter a checksum or checksum file path.")

    budget = Budget.start(settings.timeout_sec, settings.max_total_mib)

    # Check if the input refers to an existing checksum file path (supports ~).
    expanded = os.path.expanduser(trimmed)
    if os.path.isabs(expanded) and os.path.exists(expanded):
        text = read_small_text_file(expanded, budget, max_bytes=MAX_CHECKSUM_FILE_BYTES)
        parsed = parse_checksum_text(text, expanded, default_algo=settings.algorithm)
        return _verify_targets_against_manifest(
            selected, parsed, settings, budget, emit_progress, desktop
        )

    entry = parse_inline_checksum(trimmed, default_algo=settings.algorithm)
    if len(selected) > settings.max_targets:
        raise OperationError(
            f"Selected {len(selected)} files, exceeding the max files limit ({settings.max_targets})."
        )

    progress = ThrottledProgress(emit_progress, len(selected))
    outcomes: list[VerifyOutcome] = []
    try:
        for idx, path in enumerate(selected, 1):
            name = os.path.basename(path) or path
            try:
                actual = hash_file(path, entry.algorithm, budget, digest_size=entry.digest_size)
                matched = hmac.compare_digest(actual, entry.digest)
                outcomes.append(VerifyOutcome(name=name, status="OK" if matched else "FAILED"))
            except DeadlineExceeded:
                raise
            except (NotRegularFileError, UnsafePathError, OperationError, OSError) as err:
                outcomes.append(VerifyOutcome(name=name, status="ERROR", detail=str(err)))
            progress.update(idx, f"Verifying {name}")
    except DeadlineExceeded:
        _notify_timeout(outcomes, len(selected), settings, desktop)
        raise OperationError(
            f"Timed out after {settings.timeout_sec}s (verified {len(outcomes)} of {len(selected)} files)."
        )

    return _finalize_verification(
        outcomes,
        missing_count=0,
        skipped_lines=0,
        algo_label=algorithm_label(entry.algorithm),
        settings=settings,
        desktop=desktop,
    )


def _verify_manifests(
    manifests: list[ParsedChecksumFile],
    settings: PluginSettings,
    budget: Budget,
    emit_progress: ProgressFn,
    desktop: DesktopBridge,
) -> ActionResult:
    """Mode 3: verify listed files inside one or more checksum files."""
    queued: list[tuple[str, str, str, ChecksumEntry]] = []  # (display_name, abs_path, base_dir, entry)
    pre_outcomes: list[VerifyOutcome] = []
    missing_outcomes: list[VerifyOutcome] = []
    skipped_lines = sum(m.skipped_lines for m in manifests)
    algos_seen: set[str] = set()

    for manifest in manifests:
        base_dir = os.path.dirname(os.path.abspath(manifest.path))
        for entry in manifest.entries:
            algos_seen.add(entry.algorithm)
            raw_name = entry.filename
            if raw_name is None:
                inferred = infer_sidecar_target_name(manifest.path)
                if not inferred:
                    raise OperationError(
                        "Bare checksum file has no filename; select it together with the target file."
                    )
                raw_name = inferred

            try:
                display_rel, abs_path = resolve_safe_entry_path(base_dir, raw_name)
            except UnsafePathError as err:
                pre_outcomes.append(
                    VerifyOutcome(name=raw_name, status="REJECTED", detail=str(err))
                )
                continue

            if not os.path.lexists(abs_path):
                missing_outcomes.append(VerifyOutcome(name=display_rel, status="MISSING"))
                continue

            queued.append((display_rel, abs_path, base_dir, entry))

    if len(queued) > settings.max_targets:
        raise OperationError(
            f"Checksum file lists {len(queued)} present files, exceeding the max files limit ({settings.max_targets})."
        )

    progress = ThrottledProgress(emit_progress, max(1, len(queued)))
    outcomes: list[VerifyOutcome] = list(pre_outcomes)

    try:
        for idx, (display_rel, abs_path, base_dir, entry) in enumerate(queued, 1):
            try:
                actual = hash_file(
                    abs_path,
                    entry.algorithm,
                    budget,
                    digest_size=entry.digest_size,
                    base_dir=base_dir,
                )
                matched = hmac.compare_digest(actual, entry.digest)
                outcomes.append(
                    VerifyOutcome(name=display_rel, status="OK" if matched else "FAILED")
                )
            except DeadlineExceeded:
                raise
            except (NotRegularFileError, UnsafePathError, OperationError, OSError) as err:
                outcomes.append(VerifyOutcome(name=display_rel, status="ERROR", detail=str(err)))
            progress.update(idx, f"Verifying {display_rel}")
    except DeadlineExceeded:
        _notify_timeout(outcomes, len(queued), settings, desktop)
        raise OperationError(
            f"Timed out after {settings.timeout_sec}s (verified {len(outcomes) - len(pre_outcomes)} of {len(queued)} files)."
        )

    if not settings.ignore_missing:
        outcomes.extend(missing_outcomes)
        ignored_missing = 0
    else:
        ignored_missing = len(missing_outcomes)

    if len(algos_seen) == 1:
        algo_text = algorithm_label(next(iter(algos_seen)))
    else:
        algo_text = "Checksum"

    return _finalize_verification(
        outcomes,
        missing_count=ignored_missing,
        skipped_lines=skipped_lines,
        algo_label=algo_text,
        settings=settings,
        desktop=desktop,
    )


def _verify_targets_against_manifest(
    targets: list[str],
    manifest: ParsedChecksumFile,
    settings: PluginSettings,
    budget: Budget,
    emit_progress: ProgressFn,
    desktop: DesktopBridge,
    *,
    source_note: str | None = None,
) -> ActionResult:
    """Mode 2: verify explicitly selected target file(s) against one checksum file."""
    if len(targets) > settings.max_targets:
        raise OperationError(
            f"Selected {len(targets)} target files, exceeding the max files limit ({settings.max_targets})."
        )

    base_dir = os.path.realpath(os.path.dirname(os.path.abspath(manifest.path)))
    by_rel: dict[str, ChecksumEntry] = {}
    by_base: dict[str, list[ChecksumEntry]] = {}

    if not manifest.is_bare:
        for entry in manifest.entries:
            if entry.filename is None:
                continue
            try:
                norm_rel = normalize_relative_entry(entry.filename)
            except UnsafePathError:
                continue
            by_rel.setdefault(norm_rel, entry)
            base = os.path.basename(norm_rel)
            by_base.setdefault(base, []).append(entry)

    progress = ThrottledProgress(emit_progress, len(targets))
    outcomes: list[VerifyOutcome] = []
    algos_seen: set[str] = set()

    try:
        for idx, target_path in enumerate(targets, 1):
            display_name = os.path.basename(target_path) or target_path
            entry = _match_target_entry(target_path, base_dir, manifest, by_rel, by_base)
            if entry is None:
                outcomes.append(VerifyOutcome(name=display_name, status="NOT_LISTED"))
                progress.update(idx, f"Checked {display_name}")
                continue

            algos_seen.add(entry.algorithm)
            try:
                actual = hash_file(
                    target_path,
                    entry.algorithm,
                    budget,
                    digest_size=entry.digest_size,
                )
                matched = hmac.compare_digest(actual, entry.digest)
                outcomes.append(
                    VerifyOutcome(name=display_name, status="OK" if matched else "FAILED")
                )
            except DeadlineExceeded:
                raise
            except (NotRegularFileError, UnsafePathError, OperationError, OSError) as err:
                outcomes.append(
                    VerifyOutcome(name=display_name, status="ERROR", detail=str(err))
                )
            progress.update(idx, f"Verifying {display_name}")
    except DeadlineExceeded:
        _notify_timeout(outcomes, len(targets), settings, desktop)
        raise OperationError(
            f"Timed out after {settings.timeout_sec}s (verified {len(outcomes)} of {len(targets)} files)."
        )

    if len(algos_seen) == 1:
        algo_text = algorithm_label(next(iter(algos_seen)))
    else:
        algo_text = "Checksum"

    return _finalize_verification(
        outcomes,
        missing_count=0,
        skipped_lines=manifest.skipped_lines,
        algo_label=algo_text,
        settings=settings,
        desktop=desktop,
        source_note=source_note,
    )


def _match_target_entry(
    target_path: str,
    base_dir: str,
    manifest: ParsedChecksumFile,
    by_rel: dict[str, ChecksumEntry],
    by_base: dict[str, list[ChecksumEntry]],
) -> ChecksumEntry | None:
    if manifest.is_bare:
        return manifest.entries[0] if manifest.entries else None

    real_target = os.path.realpath(target_path)
    try:
        if os.path.commonpath([base_dir, real_target]) == base_dir:
            rel = os.path.relpath(real_target, base_dir).replace(os.sep, "/")
            if rel in by_rel:
                return by_rel[rel]
    except ValueError:
        pass

    base = os.path.basename(target_path)
    matches = by_base.get(base, [])
    if len(matches) == 1:
        return matches[0]
    return None


def _notify_timeout(
    outcomes: list[VerifyOutcome],
    total: int,
    settings: PluginSettings,
    desktop: DesktopBridge,
) -> None:
    if not settings.notify:
        return
    lines = [
        f"Timed out after {settings.timeout_sec}s ({len(outcomes)}/{total} checked)."
    ]
    lines.extend(o.format_line() for o in outcomes)
    desktop.notify("Checksum Timed Out", lines, urgency="critical")


def _finalize_verification(
    outcomes: list[VerifyOutcome],
    *,
    missing_count: int,
    skipped_lines: int,
    algo_label: str,
    settings: PluginSettings,
    desktop: DesktopBridge,
    source_note: str | None = None,
) -> ActionResult:
    ok_items = [o for o in outcomes if o.status == "OK"]
    bad_items = [o for o in outcomes if o.status != "OK"]

    missing_note = f"{missing_count} not present" if missing_count > 0 else ""

    # Never report OK when zero files were actually verified.
    if not bad_items and not ok_items:
        msg = (
            f"No listed files found to verify ({missing_note})."
            if missing_note
            else "No files found to verify."
        )
        if settings.notify:
            desktop.notify(f"Checksum Failed ({algo_label})", [msg], urgency="critical")
        return ActionResult(False, msg)

    # Order failures first so critical info is never truncated.
    notify_lines = [o.format_line() for o in bad_items] + [o.format_line() for o in ok_items]
    if source_note:
        notify_lines.append(f"via {sanitize_display(source_note, 100)}")
    if missing_note:
        notify_lines.append(f"({missing_note})")
    if skipped_lines > 0:
        unit = "line" if skipped_lines == 1 else "lines"
        notify_lines.append(f"({skipped_lines} malformed {unit} skipped)")

    if bad_items:
        if settings.notify:
            desktop.notify(
                f"Checksum Failed ({algo_label})",
                notify_lines,
                urgency="critical",
            )
        first_bad = bad_items[0].format_line()
        if len(outcomes) == 1 and not missing_note:
            return ActionResult(False, first_bad)
        parts = [f"{len(bad_items)} failed"]
        if ok_items:
            parts.append(f"{len(ok_items)} OK")
        if missing_note:
            parts.append(missing_note)
        return ActionResult(False, f"{first_bad} ({', '.join(parts)})")

    # All verified files matched.
    if settings.notify:
        desktop.notify(
            f"Checksum OK ({algo_label})",
            notify_lines,
            urgency="normal",
        )

    if len(ok_items) == 1:
        base_msg = ok_items[0].format_line()
        if missing_note:
            return ActionResult(True, f"{base_msg} ({missing_note})")
        return ActionResult(True, base_msg)

    base_msg = f"{len(ok_items)} files - OK"
    if missing_note:
        return ActionResult(True, f"{base_msg} ({missing_note})")
    return ActionResult(True, base_msg)
