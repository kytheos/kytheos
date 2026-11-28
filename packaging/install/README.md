# Kytheos install scripts

`install.sh` (macOS and Linux) and `install.ps1` (Windows PowerShell) are the scripts behind

```
curl -fsSL https://kytheos.com/install.sh | sh
irm https://kytheos.com/install.ps1 | iex
```

They live here, not in `apps/site`, while the site is being redesigned. When the site is ready
they will be served unchanged from `kytheos.com/install.sh` and `kytheos.com/install.ps1`
(copy the two files into the site's public folder, or add a build step that does).

## What they do

1. Detect the platform and pick the matching archive from the GitHub Release
   (`kytheos-cli-<target>.tar.xz`, or `.zip` on Windows).
2. Download the archive and its `<archive>.sha256` file, and refuse to continue if the SHA-256
   does not match.
3. If `cosign` is installed, verify the keyless Sigstore signature (`<archive>.sigstore.json`)
   against the Kytheos release workflow identity. Otherwise, if `gh` is installed and signed in,
   verify the GitHub build attestation. If a verifier runs and fails, nothing is installed.
4. Install to `~/.kytheos/bin` (macOS and Linux) or `%LOCALAPPDATA%\Kytheos\bin` (Windows).

They never use sudo, never need administrator rights, and never edit your shell profile or PATH
unless you set `KYTHEOS_ADD_TO_PATH=1` on Windows. They print the line to add when the install
directory is not on your PATH.

## Honest limits

- The checksum file is published next to the archive, so on its own it catches corrupted or
  partial downloads, not a compromised release. The signature and attestation checks are what
  prove who built the file, and they only run when `cosign` or `gh` is installed. Set
  `KYTHEOS_REQUIRE_VERIFY=1` to refuse to install without one of them.
- Linux x86_64 picks the musl build on musl systems (for example Alpine). There is no 64-bit ARM
  musl build.

## Settings

| Variable | Meaning | Default |
| --- | --- | --- |
| `KYTHEOS_VERSION` | Release tag, for example `v0.1.0` (the shell script also takes `--version`) | latest release |
| `KYTHEOS_INSTALL_DIR` | Where to install | `~/.kytheos/bin`, `%LOCALAPPDATA%\Kytheos\bin` |
| `KYTHEOS_REPO` | GitHub `owner/name` that hosts the releases | `kytheos/kytheos` |
| `KYTHEOS_DOWNLOAD_BASE` | URL of a directory with the release files (mirrors and tests; may be http) | GitHub Releases |
| `KYTHEOS_REQUIRE_VERIFY` | `1` to require a verified signature or attestation | off |
| `KYTHEOS_ADD_TO_PATH` | Windows only: `1` to add the install directory to the user PATH | off |

## Testing locally

Build a release directory with `dist build`, serve it, and point the scripts at it:

```
cd target/distrib && python3 -m http.server 8000 --bind 127.0.0.1
KYTHEOS_DOWNLOAD_BASE=http://127.0.0.1:8000 KYTHEOS_INSTALL_DIR=/tmp/kytheos-test/bin sh install.sh
```

Lint with `shellcheck -s sh install.sh`. Parse check for Windows:

```
pwsh -NoProfile -Command '$e=$null;$t=$null;[void][System.Management.Automation.Language.Parser]::ParseFile("install.ps1",[ref]$t,[ref]$e);$e'
```
