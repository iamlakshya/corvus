#!/bin/sh
# Corvus release installer: installs verified `corvusd` and `mailctl` binaries from GitHub Releases.
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/iamlakshya/corvus/main/scripts/install.sh | sh
#   curl -fsSL https://raw.githubusercontent.com/iamlakshya/corvus/main/scripts/install.sh | sh -s -- [options]
#
# Options:
#   --version <vX.Y.Z|X.Y.Z>  Install a specific release tag (default: latest release)
#   --bin-dir <DIR>           Target bin directory (default: $CORVUS_BIN_DIR or ~/.local/bin)
#   --uninstall               Remove installed corvusd and mailctl binaries (keeps data/config)
#   -h, --help                Show help
#
# Environment:
#   CORVUS_VERSION            Same as --version
#   CORVUS_BIN_DIR            Same as --bin-dir (default: ~/.local/bin)
#   CORVUS_RELEASE_BASE_URL   Mirror of https://github.com/iamlakshya/corvus/releases
#
# Everything executes inside main() at EOF so a truncated download runs nothing.
set -eu

REPO="iamlakshya/corvus"

usage() {
    cat <<'EOF'
Install Corvus (`corvusd` and `mailctl`) from verified GitHub Release archives.

Usage:
  install.sh [--version <X.Y.Z|vX.Y.Z>] [--bin-dir <DIR>] [--uninstall]

Options:
  --version <VER>   Install a specific version instead of the latest release
  --bin-dir <DIR>   Installation directory (default: ~/.local/bin)
  --uninstall       Remove corvusd and mailctl from --bin-dir (preserves data/config)
  -h, --help        Show this help message

Environment:
  CORVUS_VERSION            Same as --version
  CORVUS_BIN_DIR            Same as --bin-dir
  CORVUS_RELEASE_BASE_URL   Override release base URL (default: https://github.com/iamlakshya/corvus/releases)
EOF
}

say() {
    printf 'corvus-install: %s\n' "$*"
}

die() {
    printf 'corvus-install: error: %s\n' "$*" >&2
    exit 1
}

need_cmd() {
    command -v "$1" >/dev/null 2>&1 || die "required command '$1' not found in PATH"
}

detect_target() {
    os="$(uname -s)"
    arch="$(uname -m)"
    case "$os" in
        Linux)
            case "$arch" in
                x86_64|amd64) printf 'x86_64-unknown-linux-gnu' ;;
                aarch64|arm64) printf 'aarch64-unknown-linux-gnu' ;;
                *) die "unsupported Linux architecture: $arch" ;;
            esac
            ;;
        Darwin)
            case "$arch" in
                arm64|aarch64) printf 'aarch64-apple-darwin' ;;
                x86_64) printf 'x86_64-apple-darwin' ;;
                *) die "unsupported macOS architecture: $arch" ;;
            esac
            ;;
        *)
            die "unsupported operating system: $os (supported: Linux, macOS)"
            ;;
    esac
}

normalize_tag() {
    raw="$1"
    case "$raw" in
        v*) printf '%s' "$raw" ;;
        *) printf 'v%s' "$raw" ;;
    esac
}

resolve_latest_tag() {
    base_url="$1"
    # Prefer GitHub API when pointing at github.com; fall back to HTTP redirect on mirrors.
    case "$base_url" in
        "https://github.com/${REPO}/releases")
            api_json="$(curl -fsSL -H 'Accept: application/vnd.github+json' \
                "https://api.github.com/repos/${REPO}/releases/latest")" \
                || die "failed to query latest release from GitHub API"
            tag="$(printf '%s' "$api_json" | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
            [ -n "$tag" ] || die "could not parse tag_name from GitHub API response"
            printf '%s' "$tag"
            ;;
        *)
            final_url="$(curl -fsSL -o /dev/null -w '%{url_effective}' "${base_url}/latest")" \
                || die "failed to resolve latest release tag from ${base_url}/latest"
            tag="$(printf '%s' "$final_url" | sed 's#.*/##')"
            [ -n "$tag" ] || die "could not parse release tag from redirect URL: $final_url"
            printf '%s' "$tag"
            ;;
    esac
}

verify_sha256() {
    archive_file="$1"
    sums_file="$2"
    archive_name="$(basename "$archive_file")"
    expected="$(awk -v name="$archive_name" '$2 == name || $2 == ("*" name) { print $1; exit }' "$sums_file")"
    [ -n "$expected" ] || die "checksum entry for ${archive_name} not found in SHA256SUMS.txt"

    if command -v sha256sum >/dev/null 2>&1; then
        actual="$(sha256sum "$archive_file" | awk '{ print $1 }')"
    elif command -v shasum >/dev/null 2>&1; then
        actual="$(shasum -a 256 "$archive_file" | awk '{ print $1 }')"
    else
        die "neither sha256sum nor shasum found to verify archive integrity"
    fi

    [ "$actual" = "$expected" ] || die "SHA-256 mismatch for ${archive_name} (expected ${expected}, got ${actual})"
}

main() {
    version="${CORVUS_VERSION:-}"
    bin_dir="${CORVUS_BIN_DIR:-${HOME}/.local/bin}"
    base_url="${CORVUS_RELEASE_BASE_URL:-https://github.com/${REPO}/releases}"
    uninstall=0

    while [ "$#" -gt 0 ]; do
        case "$1" in
            --version)
                [ "$#" -ge 2 ] || die "--version requires an argument"
                version="$2"
                shift 2
                ;;
            --bin-dir)
                [ "$#" -ge 2 ] || die "--bin-dir requires an argument"
                bin_dir="$2"
                shift 2
                ;;
            --uninstall)
                uninstall=1
                shift
                ;;
            -h|--help)
                usage
                exit 0
                ;;
            *)
                die "unknown option: $1 (try --help)"
                ;;
        esac
    done

    if [ "$uninstall" -eq 1 ]; then
        rm -f "${bin_dir}/corvusd" "${bin_dir}/mailctl"
        say "removed corvusd and mailctl from ${bin_dir} (data and config untouched)"
        exit 0
    fi

    need_cmd curl
    need_cmd tar
    need_cmd awk
    need_cmd sed

    target="$(detect_target)"
    if [ -n "$version" ]; then
        tag="$(normalize_tag "$version")"
    else
        say "resolving latest release tag..."
        tag="$(resolve_latest_tag "$base_url")"
    fi

    stage="corvus-${tag}-${target}"
    archive="${stage}.tar.gz"
    dl_dir="${base_url%/}/download/${tag}"

    tmp_dir="$(mktemp -d)"
    trap 'rm -rf "$tmp_dir"' EXIT INT TERM

    say "downloading ${archive} (${tag}, ${target})..."
    curl -fsSL -o "${tmp_dir}/${archive}" "${dl_dir}/${archive}" \
        || die "failed to download ${dl_dir}/${archive}"
    curl -fsSL -o "${tmp_dir}/SHA256SUMS.txt" "${dl_dir}/SHA256SUMS.txt" \
        || die "failed to download ${dl_dir}/SHA256SUMS.txt"

    say "verifying SHA-256 checksum..."
    verify_sha256 "${tmp_dir}/${archive}" "${tmp_dir}/SHA256SUMS.txt"

    tar -xzf "${tmp_dir}/${archive}" -C "$tmp_dir"
    extracted="${tmp_dir}/${stage}"
    [ -x "${extracted}/corvusd" ] || die "corvusd binary missing in archive"
    [ -x "${extracted}/mailctl" ] || die "mailctl binary missing in archive"

    mkdir -p "$bin_dir"
    # Atomic replace via staged temp files in destination directory.
    cp "${extracted}/corvusd" "${bin_dir}/.corvusd.tmp.$$"
    cp "${extracted}/mailctl" "${bin_dir}/.mailctl.tmp.$$"
    chmod 0755 "${bin_dir}/.corvusd.tmp.$$" "${bin_dir}/.mailctl.tmp.$$"
    mv -f "${bin_dir}/.corvusd.tmp.$$" "${bin_dir}/corvusd"
    mv -f "${bin_dir}/.mailctl.tmp.$$" "${bin_dir}/mailctl"

    say "installed corvusd and mailctl (${tag}) into ${bin_dir}"
    case ":${PATH}:" in
        *":${bin_dir}:"*) ;;
        *)
            say "note: ${bin_dir} is not currently on your PATH. Add: export PATH=\"${bin_dir}:\$PATH\""
            ;;
    esac
}

main "$@"
