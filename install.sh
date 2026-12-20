#!/bin/sh
# StewardKit zero-tap POSIX installer (macOS arm64/amd64, Linux amd64/arm64).
# Verifies SHA-256 checksums fail-closed before extracting or installing.
set -eu

DEFAULT_REPO="mitchell-abbott/stewardkit"
VERSION="${STEWARDKIT_VERSION:-}"
INSTALL_DIR="${STEWARDKIT_INSTALL_DIR:-}"
REPO="${STEWARDKIT_REPO:-$DEFAULT_REPO}"
DRY_RUN=0

TMP_DIR=""
STAGE_BIN=""

usage() {
  cat <<'EOF'
Usage: install.sh [OPTIONS]

Install the stewardkit static binary from GitHub Releases with mandatory
SHA-256 checksum verification.

Options:
  --version <vX.Y.Z|X.Y.Z>  Release version to install (default: latest;
                            env: STEWARDKIT_VERSION)
  --install-dir <dir>       Destination directory (default: $HOME/.local/bin;
                            env: STEWARDKIT_INSTALL_DIR)
  --repo <owner/name>       GitHub repository (default: mitchell-abbott/stewardkit;
                            env: STEWARDKIT_REPO)
  --dry-run                 Resolve platform, version, and URLs without installing
  -h, --help                Show this help message and exit
EOF
}

die() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}

cleanup() {
  if [ -n "${STAGE_BIN:-}" ] && [ -e "$STAGE_BIN" ]; then
    rm -f "$STAGE_BIN" || true
  fi
  STAGE_BIN=""
  if [ -n "${TMP_DIR:-}" ] && [ -d "$TMP_DIR" ]; then
    rm -rf "$TMP_DIR" || true
  fi
  TMP_DIR=""
}

trap 'cleanup' EXIT
trap 'cleanup; exit 129' HUP
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

validate_repo() {
  _repo="$1"
  case "$_repo" in
    ""|*[!A-Za-z0-9._/-]*) return 1 ;;
  esac
  if ! printf '%s\n' "$_repo" | grep -Eq '^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$'; then
    return 1
  fi
  _owner="${_repo%%/*}"
  _name="${_repo#*/}"
  case "$_owner" in
    .|..) return 1 ;;
  esac
  case "$_name" in
    .|..) return 1 ;;
  esac
  return 0
}

validate_semver() {
  _ver="$1"
  case "$_ver" in
    ""|*[!0-9.v]*) return 1 ;;
  esac
  printf '%s\n' "$_ver" | grep -Eq '^v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'
}

parse_args() {
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --version)
        [ "$#" -ge 2 ] || die "--version requires a value"
        VERSION="$2"
        shift 2
        ;;
      --version=*)
        VERSION="${1#--version=}"
        shift
        ;;
      --install-dir)
        [ "$#" -ge 2 ] || die "--install-dir requires a value"
        INSTALL_DIR="$2"
        shift 2
        ;;
      --install-dir=*)
        INSTALL_DIR="${1#--install-dir=}"
        shift
        ;;
      --repo)
        [ "$#" -ge 2 ] || die "--repo requires a value"
        REPO="$2"
        shift 2
        ;;
      --repo=*)
        REPO="${1#--repo=}"
        shift
        ;;
      --dry-run)
        DRY_RUN=1
        shift
        ;;
      -h|--help)
        usage
        exit 0
        ;;
      *)
        die "unknown option: $1 (run with --help for usage)"
        ;;
    esac
  done
}

detect_platform() {
  _raw_os="$(uname -s 2>/dev/null || true)"
  case "$_raw_os" in
    Darwin) OS="darwin" ;;
    Linux)  OS="linux" ;;
    *)      die "unsupported operating system: ${_raw_os:-unknown} (supported: Darwin, Linux)" ;;
  esac

  _raw_arch="$(uname -m 2>/dev/null || true)"
  case "$_raw_arch" in
    arm64|aarch64) OS_ARCH="arm64" ;;
    x86_64|amd64)  OS_ARCH="amd64" ;;
    *)             die "unsupported architecture: ${_raw_arch:-unknown} (supported: amd64, arm64)" ;;
  esac
}

detect_downloader() {
  if command -v curl >/dev/null 2>&1; then
    DOWNLOADER="curl"
  elif command -v wget >/dev/null 2>&1; then
    DOWNLOADER="wget"
  else
    die "neither curl nor wget is installed; cannot download stewardkit"
  fi
}

http_get_text() {
  _url="$1"
  if [ "$DOWNLOADER" = "curl" ]; then
    curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 \
      --connect-timeout 15 --max-time 30 --retry 3 --retry-delay 2 \
      -H "Accept: application/vnd.github+json" \
      -H "User-Agent: stewardkit-installer" \
      "$_url"
  else
    wget -qO- --https-only --secure-protocol=TLSv1_2 \
      --timeout=30 --tries=3 --waitretry=2 \
      --header="Accept: application/vnd.github+json" \
      --header="User-Agent: stewardkit-installer" \
      "$_url"
  fi
}

http_download_file() {
  _url="$1"
  _dest="$2"
  _max_time="${3:-120}"
  if [ "$DOWNLOADER" = "curl" ]; then
    curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 \
      --connect-timeout 15 --max-time "$_max_time" --retry 3 --retry-delay 2 \
      -H "User-Agent: stewardkit-installer" \
      -o "$_dest" "$_url"
  else
    wget -q --https-only --secure-protocol=TLSv1_2 \
      --timeout=30 --tries=3 --waitretry=2 \
      --header="User-Agent: stewardkit-installer" \
      -O "$_dest" "$_url"
  fi
}

resolve_latest_tag() {
  _api_url="https://api.github.com/repos/${REPO}/releases/latest"
  _api_body=""
  _resolved=""

  if _api_body="$(http_get_text "$_api_url" 2>/dev/null)"; then
    _resolved="$(printf '%s\n' "$_api_body" | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
  fi

  if [ -z "$_resolved" ] && [ "$DOWNLOADER" = "curl" ]; then
    _latest_url="https://github.com/${REPO}/releases/latest"
    _effective="$(curl -fsSLI --proto '=https' --proto-redir '=https' --tlsv1.2 \
      --connect-timeout 15 --max-time 30 --retry 3 --retry-delay 2 \
      -H "User-Agent: stewardkit-installer" \
      -o /dev/null -w '%{url_effective}' "$_latest_url" 2>/dev/null || true)"
    _prefix="https://github.com/${REPO}/releases/tag/"
    case "$_effective" in
      "${_prefix}"*)
        _resolved="${_effective#"$_prefix"}"
        ;;
    esac
  fi

  [ -n "$_resolved" ] || die "failed to resolve latest release tag from ${REPO}"
  printf '%s' "$_resolved"
}

compute_sha256() {
  _file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$_file" | awk '{ print tolower($1) }'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$_file" | awk '{ print tolower($1) }'
  else
    die "neither sha256sum nor shasum is installed; refusing to install unverified binary"
  fi
}

verify_checksum() {
  _archive_path="$1"
  _archive_name="$2"
  _checksums_path="$3"

  _expected="$(
    awk -v target="$_archive_name" '
      {
        gsub(/\r$/, "", $0)
        if (NF == 2) {
          file = $2
          sub(/^\*/, "", file)
          if (file == target) {
            print tolower($1)
            found++
          }
        }
      }
      END {
        if (found != 1) {
          exit 1
        }
      }
    ' "$_checksums_path"
  )" || die "failed to locate unique SHA-256 entry for ${_archive_name} in checksums.txt"

  case "$_expected" in
    *[!0-9a-f]*) die "invalid SHA-256 digest in checksums.txt for ${_archive_name}" ;;
  esac
  if [ "${#_expected}" -ne 64 ]; then
    die "invalid SHA-256 digest length in checksums.txt for ${_archive_name}"
  fi

  _actual="$(compute_sha256 "$_archive_path")"
  case "$_actual" in
    *[!0-9a-f]*) die "unexpected SHA-256 tool output" ;;
  esac
  if [ "${#_actual}" -ne 64 ]; then
    die "unexpected SHA-256 digest length from verification tool"
  fi

  if [ "$_actual" != "$_expected" ]; then
    die "SHA-256 verification failed for ${_archive_name} (expected ${_expected}, got ${_actual})"
  fi
}

main() {
  parse_args "$@"

  validate_repo "$REPO" || die "invalid --repo value: ${REPO} (expected owner/name)"

  if [ -z "$INSTALL_DIR" ]; then
    [ -n "${HOME:-}" ] || die "HOME is unset; pass --install-dir <dir>"
    INSTALL_DIR="${HOME}/.local/bin"
  fi

  detect_platform
  detect_downloader

  if [ -z "$VERSION" ] || [ "$VERSION" = "latest" ]; then
    RAW_TAG="$(resolve_latest_tag)"
  else
    RAW_TAG="$VERSION"
  fi

  validate_semver "$RAW_TAG" || die "invalid release version: ${RAW_TAG} (expected SemVer vX.Y.Z or X.Y.Z)"

  VER="${RAW_TAG#v}"
  TAG="v${VER}"
  ARCHIVE="stewardkit_${VER}_${OS}_${OS_ARCH}.tar.gz"
  BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"
  ARCHIVE_URL="${BASE_URL}/${ARCHIVE}"
  CHECKSUMS_URL="${BASE_URL}/checksums.txt"

  if [ "$DRY_RUN" -eq 1 ]; then
    printf 'dry-run: stewardkit installer plan\n'
    printf '  repo:        %s\n' "$REPO"
    printf '  platform:    %s/%s\n' "$OS" "$OS_ARCH"
    printf '  version:     %s\n' "$TAG"
    printf '  archive:     %s\n' "$ARCHIVE_URL"
    printf '  checksums:   %s\n' "$CHECKSUMS_URL"
    printf '  install_dir: %s\n' "$INSTALL_DIR"
    printf '  target:      %s/stewardkit\n' "$INSTALL_DIR"
    exit 0
  fi

  # Verify SHA-256 tool availability up front (fail-closed before downloading).
  if ! command -v sha256sum >/dev/null 2>&1 && ! command -v shasum >/dev/null 2>&1; then
    die "neither sha256sum nor shasum is installed; refusing to install unverified binary"
  fi
  command -v tar >/dev/null 2>&1 || die "tar is required to extract ${ARCHIVE}"

  _tmp_base="${TMPDIR:-/tmp}"
  TMP_DIR="$(mktemp -d "${_tmp_base%/}/stewardkit-install.XXXXXX")"

  printf 'Downloading stewardkit %s (%s/%s)...\n' "$TAG" "$OS" "$OS_ARCH"
  http_download_file "$ARCHIVE_URL" "${TMP_DIR}/${ARCHIVE}" 120 || die "failed to download ${ARCHIVE_URL}"
  http_download_file "$CHECKSUMS_URL" "${TMP_DIR}/checksums.txt" 30 || die "failed to download ${CHECKSUMS_URL}"

  verify_checksum "${TMP_DIR}/${ARCHIVE}" "$ARCHIVE" "${TMP_DIR}/checksums.txt"
  printf 'SHA-256 verified: %s\n' "$ARCHIVE"

  BIN_MEMBER="$(tar -tzf "${TMP_DIR}/${ARCHIVE}" | awk '$0 == "stewardkit" || $0 == "./stewardkit" { count++; match_path = $0 } END { if (count == 1) print match_path }')"
  [ -n "$BIN_MEMBER" ] || die "archive ${ARCHIVE} must contain a unique top-level stewardkit binary"

  mkdir -p "${TMP_DIR}/extract"
  tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "${TMP_DIR}/extract" "$BIN_MEMBER"

  EXTRACTED_BIN="${TMP_DIR}/extract/stewardkit"
  if [ ! -f "$EXTRACTED_BIN" ] || [ -L "$EXTRACTED_BIN" ]; then
    die "extracted stewardkit is missing or is not a regular non-symlink file"
  fi

  mkdir -p "$INSTALL_DIR"
  [ -d "$INSTALL_DIR" ] || die "install directory is not a directory: ${INSTALL_DIR}"

  DEST_BIN="${INSTALL_DIR}/stewardkit"
  if [ -d "$DEST_BIN" ]; then
    die "destination path is a directory: ${DEST_BIN}"
  fi

  STAGE_BIN="$(mktemp "${INSTALL_DIR}/.stewardkit.tmp.XXXXXX")"
  cp "$EXTRACTED_BIN" "$STAGE_BIN"
  chmod 0755 "$STAGE_BIN"
  mv -f "$STAGE_BIN" "$DEST_BIN"
  STAGE_BIN=""

  INSTALLED_VER="$("$DEST_BIN" --version)"
  printf 'Installed %s to %s\n' "$INSTALLED_VER" "$DEST_BIN"

  case ":${PATH:-}:" in
    *":${INSTALL_DIR}:"*) ;;
    *)
      printf '\nNote: %s is not on your PATH. Add it to your shell profile:\n' "$INSTALL_DIR"
      printf '  export PATH="%s:%s"\n' "$INSTALL_DIR" "\$PATH"
      ;;
  esac
}

main "$@"
