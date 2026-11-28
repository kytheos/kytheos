#!/bin/sh
# Kytheos CLI installer for macOS and Linux.
#
#   curl -fsSL https://kytheos.com/install.sh | sh
#   curl -fsSL https://kytheos.com/install.sh | sh -s -- --version v0.1.0
#
# What it does: finds your platform, downloads the matching archive from GitHub Releases,
# checks its SHA-256 against the published checksums file, optionally verifies the Sigstore
# signature (cosign) or the GitHub attestation (gh) when those tools are installed, and puts
# the `kytheos` binary in ~/.kytheos/bin. It never uses sudo and never edits your shell profile.
#
# Settings (environment variables, all optional):
#   KYTHEOS_INSTALL_DIR     where to install (default: $HOME/.kytheos/bin)
#   KYTHEOS_VERSION         release tag such as v0.1.0 (default: latest release)
#   KYTHEOS_REPO            GitHub owner/name that hosts releases (default: kytheos/kytheos)
#   KYTHEOS_DOWNLOAD_BASE   full URL of a directory holding the release files, for mirrors and tests
#   KYTHEOS_REQUIRE_VERIFY  set to 1 to refuse to install unless the signature or attestation
#                           could be verified (needs cosign or gh)

set -eu

REPO="${KYTHEOS_REPO:-kytheos/kytheos}"
INSTALL_DIR="${KYTHEOS_INSTALL_DIR:-$HOME/.kytheos/bin}"
VERSION="${KYTHEOS_VERSION:-}"
BASE="${KYTHEOS_DOWNLOAD_BASE:-}"
REQUIRE_VERIFY="${KYTHEOS_REQUIRE_VERIFY:-0}"
PACKAGE="kytheos-cli"
# Downloads must be https, unless the caller points KYTHEOS_DOWNLOAD_BASE at their own mirror.
PROTO="=https"
if [ -n "$BASE" ]; then
  PROTO="=https,http,file"
fi

say() { printf '%s\n' "$*"; }
warn() { printf 'Note: %s\n' "$*" >&2; }
die() {
  printf 'Error: %s\n' "$*" >&2
  exit 1
}

usage() {
  cat <<'EOF'
Install the Kytheos command line tool.

Usage: install.sh [--version vX.Y.Z] [--dir DIRECTORY]

  --version   Release to install (default: the latest release)
  --dir       Install directory (default: ~/.kytheos/bin)
  --help      Show this help

Nothing is installed with sudo and your shell profile is not changed.
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --version)
      [ $# -ge 2 ] || die "--version needs a value, for example --version v0.1.0"
      VERSION="$2"
      shift 2
      ;;
    --dir)
      [ $# -ge 2 ] || die "--dir needs a value"
      INSTALL_DIR="$2"
      shift 2
      ;;
    -h | --help)
      usage
      exit 0
      ;;
    *)
      usage >&2
      die "Unknown option: $1"
      ;;
  esac
done

have() { command -v "$1" >/dev/null 2>&1; }

# ---- platform -------------------------------------------------------------------------------

detect_target() {
  os=$(uname -s)
  arch=$(uname -m)
  case "$os" in
    Darwin)
      case "$arch" in
        arm64 | aarch64) echo "aarch64-apple-darwin" ;;
        x86_64)
          # An Intel shell running under Rosetta on an Apple Silicon Mac: use the native build.
          if [ "$(sysctl -n sysctl.proc_translated 2>/dev/null || echo 0)" = "1" ]; then
            echo "aarch64-apple-darwin"
          else
            echo "x86_64-apple-darwin"
          fi
          ;;
        *) die "Unsupported Mac processor: $arch" ;;
      esac
      ;;
    Linux)
      is_musl=0
      if have ldd && ldd --version 2>&1 | grep -qi musl; then
        is_musl=1
      fi
      case "$arch" in
        x86_64 | amd64)
          if [ "$is_musl" = 1 ]; then
            echo "x86_64-unknown-linux-musl"
          else
            echo "x86_64-unknown-linux-gnu"
          fi
          ;;
        aarch64 | arm64)
          if [ "$is_musl" = 1 ]; then
            die "There is no build for 64-bit ARM Linux with musl (for example Alpine). Use a glibc based system or build from source."
          fi
          echo "aarch64-unknown-linux-gnu"
          ;;
        *) die "Unsupported Linux processor: $arch" ;;
      esac
      ;;
    *)
      die "Unsupported system: $os. On Windows use: irm https://kytheos.com/install.ps1 | iex"
      ;;
  esac
}

# ---- downloads and hashing ---------------------------------------------------------------------

download() { # url destination
  if have curl; then
    curl --proto "$PROTO" --tlsv1.2 -fsSL "$1" -o "$2"
  elif have wget; then
    if [ "$PROTO" = "=https" ]; then
      wget -q --https-only -O "$2" "$1"
    else
      wget -q -O "$2" "$1"
    fi
  else
    die "Neither curl nor wget is installed. Install one of them and run this again."
  fi
}

sha256_of() {
  if have sha256sum; then
    sha256sum "$1" | awk '{print $1}'
  elif have shasum; then
    shasum -a 256 "$1" | awk '{print $1}'
  elif have openssl; then
    openssl dgst -sha256 "$1" | awk '{print $NF}'
  else
    die "No SHA-256 tool found (sha256sum, shasum or openssl), so the download cannot be checked."
  fi
}

# ---- go ---------------------------------------------------------------------------------------

TARGET=$(detect_target)
ARCHIVE="${PACKAGE}-${TARGET}.tar.xz"
CHECKSUMS="${ARCHIVE}.sha256"

if [ -z "$BASE" ]; then
  if [ -n "$VERSION" ]; then
    case "$VERSION" in
      v*) ;;
      *) VERSION="v$VERSION" ;;
    esac
    BASE="https://github.com/${REPO}/releases/download/${VERSION}"
  else
    BASE="https://github.com/${REPO}/releases/latest/download"
  fi
fi

have tar || die "tar is required."
# bsdtar (macOS) unpacks .xz itself; GNU tar needs the xz program.
if ! tar --version 2>&1 | grep -qi bsdtar; then
  have xz || die "xz is required to unpack the download. Install it (for example: apt install xz-utils) and run this again."
fi

TMP=$(mktemp -d 2>/dev/null || mktemp -d -t kytheos)
trap 'rm -rf "$TMP"' EXIT INT TERM

say "Installing the Kytheos CLI for ${TARGET}"
say "Downloading ${ARCHIVE}"
download "${BASE}/${ARCHIVE}" "$TMP/$ARCHIVE" || die "Could not download ${BASE}/${ARCHIVE}. Check the version and your connection."
download "${BASE}/${CHECKSUMS}" "$TMP/$CHECKSUMS" || die "Could not download the checksum file ${BASE}/${CHECKSUMS}."

# Checksum: the file holds one "<hash> *<name>" line (dist writes one file per archive).
expected=$(awk -v f="$ARCHIVE" '{ n = $2; sub(/^\*/, "", n); if (n == f) { print $1; exit } }' "$TMP/$CHECKSUMS")
[ -n "$expected" ] || die "The checksum file has no entry for ${ARCHIVE}. Nothing was installed."
actual=$(sha256_of "$TMP/$ARCHIVE")
if [ "$expected" != "$actual" ]; then
  die "Checksum mismatch for ${ARCHIVE} (expected ${expected}, got ${actual}). The download may be corrupted or tampered with. Nothing was installed."
fi
say "Checksum OK (SHA-256 ${actual})"

# Signature or attestation, when a verifier is installed. The checksum above only proves the
# file matches the list published beside it; these prove it was built by the Kytheos release
# workflow.
verified=0
IDENTITY="^https://github\\.com/${REPO}/\\.github/workflows/release\\.yml@refs/tags/v.*$"
OIDC_ISSUER="https://token.actions.githubusercontent.com"
if have cosign; then
  if download "${BASE}/${ARCHIVE}.sigstore.json" "$TMP/${ARCHIVE}.sigstore.json" 2>/dev/null; then
    if cosign verify-blob \
      --bundle "$TMP/${ARCHIVE}.sigstore.json" \
      --certificate-identity-regexp "$IDENTITY" \
      --certificate-oidc-issuer "$OIDC_ISSUER" \
      "$TMP/$ARCHIVE" >/dev/null 2>&1; then
      say "Signature OK (cosign, signed by the Kytheos release workflow)"
      verified=1
    else
      die "The cosign signature did not verify. Nothing was installed."
    fi
  else
    warn "No cosign signature was published for this download, so it was not verified."
  fi
fi
if [ "$verified" = 0 ] && have gh; then
  if gh auth status >/dev/null 2>&1; then
    if gh attestation verify "$TMP/$ARCHIVE" --repo "$REPO" >/dev/null 2>&1; then
      say "Attestation OK (GitHub build provenance)"
      verified=1
    else
      die "The GitHub attestation did not verify. Nothing was installed."
    fi
  else
    warn "gh is installed but not signed in, so the build attestation was not checked."
  fi
fi
if [ "$verified" = 0 ]; then
  if [ "$REQUIRE_VERIFY" = "1" ]; then
    die "KYTHEOS_REQUIRE_VERIFY is set and the signature could not be verified. Install cosign or gh and try again."
  fi
  say "Signature not checked (install cosign or gh to verify who built it)."
fi

# Unpack and install.
mkdir "$TMP/x"
tar -xJf "$TMP/$ARCHIVE" -C "$TMP/x" || die "Could not unpack ${ARCHIVE}."
BIN=$(find "$TMP/x" -type f -name kytheos | head -n 1)
[ -n "$BIN" ] || die "The archive does not contain the kytheos program."

mkdir -p "$INSTALL_DIR" || die "Could not create ${INSTALL_DIR}."
cp "$BIN" "$INSTALL_DIR/kytheos.new" || die "Could not write to ${INSTALL_DIR}."
chmod 755 "$INSTALL_DIR/kytheos.new"
mv -f "$INSTALL_DIR/kytheos.new" "$INSTALL_DIR/kytheos"

say ""
say "Installed ${INSTALL_DIR}/kytheos"
if "$INSTALL_DIR/kytheos" --version >/dev/null 2>&1; then
  "$INSTALL_DIR/kytheos" --version
fi

case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    say ""
    say "${INSTALL_DIR} is not on your PATH yet. Add this line to your shell profile:"
    say "  export PATH=\"${INSTALL_DIR}:\$PATH\""
    ;;
esac
say ""
say "Try: kytheos prompt-check --help"
