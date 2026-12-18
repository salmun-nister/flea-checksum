# flea-checksum

Calculate and verify file checksums from the file menu in [Flea](https://github.com/thisisgm/flea).

Uses Flea's native `menu-action` plugin kind (`salmun-nister.flea-checksum`) with generated settings,
progress updates, and Flea's native input card—no extra GUI window or shell wrapper required.

## Requirements

- Flea 0.4.3 or newer with plugin support.
- System Python 3 at `/usr/bin/python3` (standard library only). The entrypoint calls
  `/usr/bin/python3` directly rather than `/usr/bin/env python3` so version-manager shims do not
  abort under Flea's 512 MiB plugin address-space limit.
- Optional: `notify-send` for multi-line desktop notifications and `wl-copy` for copying calculated
  checksums to the Wayland clipboard. Both degrade gracefully if absent.

## Install

```sh
flea plugin add https://github.com/salmun-nister/flea-checksum.git
flea plugin enable salmun-nister.flea-checksum
```

Confirm with:

```sh
flea plugin list
```

Restart any already-open Flea window so Settings > Plugins and the file menu pick up the plugin.

To pull updates later (Git installations):

```sh
flea plugin update salmun-nister.flea-checksum
```

To install from a local checkout instead:

```sh
flea plugin validate "$PWD"
flea plugin add "$PWD"
flea plugin enable salmun-nister.flea-checksum
```

Folder installations are copies, so remove, add, and enable again after local edits.

To uninstall:

```sh
flea plugin disable salmun-nister.flea-checksum
flea plugin remove salmun-nister.flea-checksum
```

## Actions

1. **Calculate Checksum** (`salmun-nister.flea-checksum:calculate`)
   - Hashes one or more selected files using the configured default algorithm (SHA-256 by default).
   - Copies the digest (or GNU `<hash>  <filename>` lines for multiple files) via detached `wl-copy`
     when enabled.
   - Reports the result in Flea's status line and via `notify-send` when enabled.

2. **Verify Checksum File** (`salmun-nister.flea-checksum:verify-file`)
   - **Checksum file(s) selected alone**: parses each checksum file and verifies listed files
     relative to its directory, reporting `<filename> - OK / FAILED / MISSING`. With **Ignore
     missing files** enabled (default), partial release downloads succeed as long as at least one
     listed file matches (e.g., `archive.tar.gz - OK (12 not present)`).
   - **Target file(s) + one checksum file selected together**: verifies only the selected target
     file(s) against that checksum file (multi-file manifests or single-hash sidecars).
   - **Target file(s) selected alone**: detects that the selection is not a checksum file and, when
     **Auto-find checksum file in folder** is enabled (default), checks the same folder for a
     matching sidecar (`<file>.sha256`, etc.) or checksum manifest (`SHA256SUMS`, `checksums.txt`,
     etc.).

3. **Verify Against Checksum** (`salmun-nister.flea-checksum:verify-input`)
   - Opens Flea's native input card to compare selected file(s) against a pasted hex digest,
     `<algo>:<hex>`, GNU/BSD sum line, or a path to a checksum file in another folder.

## Supported formats & algorithms

- **Algorithms**: SHA-256, SHA-512, SHA-384, SHA-224, SHA-1, MD5, BLAKE2b, BLAKE2s (auto-detected
  from BSD tags, filename hints, or digest length).
- **Formats**: GNU (`<hash>  <file>`, `<hash> *<file>`, backslash-escaped names), BSD/OpenSSL
  (`SHA256 (file) = <hash>`), single-hash sidecars (`file.iso.sha256`), and PGP-clearsigned
  checksum files.

## Settings

Configured in Flea under **Settings > Plugins > Checksum**:

| Setting | Default | Description |
| --- | --- | --- |
| Default algorithm | `SHA-256` | Used for Calculate Checksum and ambiguous digest lengths. |
| Copy calculated checksum | On | Copy calculated checksums to clipboard via `wl-copy`. |
| Show desktop notifications | On | Show per-file results via `notify-send`. |
| Ignore missing files in checksum manifests | On | Allow absent entries if ≥1 listed file matches (still notes count). |
| Auto-find checksum file in folder | On | Look for a matching sidecar/manifest when run on a regular file. |
| Request timeout | `24 s` | Soft deadline (5–26 s) before Flea's 30 s plugin timeout. |
| Max files per run | `64` | Maximum files hashed per action (1–512). |
| Max total read size | `0 MiB` | Optional cap on total bytes read per run (`0` = unlimited within timeout). |

## Hardening & limits

- **Soft request deadline**: hashes in 1 MiB chunks with a configurable soft deadline (default 24 s)
  and `SIGALRM` stall protection so slow storage returns an ordinary error instead of hitting Flea's
  30-second kill switch.
- **Regular-file enforcement**: opens files with `O_NONBLOCK` and checks `fstat()` (`S_ISREG`)
  before reading—prevents blocking on FIFOs, sockets, devices, or folders.
- **Path & symlink containment**: rejects absolute paths, `..` traversal, and symlinks escaping the
  checksum file's directory (with dev/inode re-check).
- **Bounded parsing & scans**: rejects binary manifests, caps checksum files at 1 MiB / 2,000 lines,
  and bounds companion folder scans to 2,000 directory entries / 16 checksum-named candidates.
- **Output sanitization**: strips control characters and bidi overrides before emitting Flea
  messages or notifications.

## Optional keybindings

Bind any action in `~/.config/flea/keys.toml`:

```toml
[[ctrlshift]]
key = "K"
action = "salmun-nister.flea-checksum:verify-file"
```

## Testing

```sh
PYTHONDONTWRITEBYTECODE=1 /usr/bin/python3 -m unittest discover -s tests -v
```

When `flea` is installed, the suite also runs end-to-end supervisor lifecycle and runtime checks in
an isolated XDG sandbox.

## License

[MIT](LICENSE)
