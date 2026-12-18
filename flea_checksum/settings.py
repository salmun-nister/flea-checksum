"""Settings parsing and defensive clamping matching manifest.json."""

from dataclasses import dataclass

CHOICE_ALGORITHMS = ("sha256", "sha512", "sha1", "md5", "blake2b")


@dataclass(frozen=True)
class PluginSettings:
    algorithm: str = "sha256"
    copy_to_clipboard: bool = True
    notify: bool = True
    ignore_missing: bool = True
    auto_find_checksum_file: bool = True
    timeout_sec: int = 24
    max_targets: int = 64
    max_total_mib: int = 0

    @classmethod
    def from_dict(cls, raw: object) -> "PluginSettings":
        if not isinstance(raw, dict):
            return cls()

        algo = raw.get("algorithm")
        if not isinstance(algo, str) or algo not in CHOICE_ALGORITHMS:
            algo = cls.algorithm

        copy_clip = raw.get("copyToClipboard")
        if not isinstance(copy_clip, bool):
            copy_clip = cls.copy_to_clipboard

        notify = raw.get("notify")
        if not isinstance(notify, bool):
            notify = cls.notify

        ignore_missing = raw.get("ignoreMissing")
        if not isinstance(ignore_missing, bool):
            ignore_missing = cls.ignore_missing

        auto_find = raw.get("autoFindChecksumFile")
        if not isinstance(auto_find, bool):
            auto_find = cls.auto_find_checksum_file

        timeout_sec = _clamp_int(raw.get("timeoutSec"), 5, 26, cls.timeout_sec)
        max_targets = _clamp_int(raw.get("maxTargets"), 1, 512, cls.max_targets)
        max_total_mib = _clamp_int(raw.get("maxTotalMiB"), 0, 65536, cls.max_total_mib)

        return cls(
            algorithm=algo,
            copy_to_clipboard=copy_clip,
            notify=notify,
            ignore_missing=ignore_missing,
            auto_find_checksum_file=auto_find,
            timeout_sec=timeout_sec,
            max_targets=max_targets,
            max_total_mib=max_total_mib,
        )


def _clamp_int(value: object, low: int, high: int, default: int) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return default
    if isinstance(value, float) and (value != value or value in (float("inf"), float("-inf"))):
        return default
    whole = int(round(value))
    if whole < low:
        return low
    if whole > high:
        return high
    return whole
