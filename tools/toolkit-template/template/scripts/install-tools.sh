#!/usr/bin/env bash
# Installs the pinned prek and betterleaks release binaries into .cache/bin.
#
# The downloaded archives are kept in .cache/downloads. On every run each archive is
# checked against the SHA-256 below and the binary is extracted from it again, so the
# binary in .cache/bin is always the one that checksum covers. An archive that is
# missing or does not match is downloaded again, and nothing is extracted from a
# download that fails the check. Supported: macOS arm64, Linux x86_64 and Linux arm64.
set -euo pipefail

# Release tag and SHA-256 of the archive for each platform. The three tags of one tool
# are always the same.
BETTERLEAKS_DARWIN_ARM64="v1.10.1 ca91eb3b006f15478411f235b5e2712fb15cea74f6701ebadc2364efe0af1403" # betterleaks/betterleaks
BETTERLEAKS_LINUX_X64="v1.10.1 c174b42d7aa60caf58c0c3e555c0e4bed01fe6b0d99a412bce777b5af4ce913e" # betterleaks/betterleaks
BETTERLEAKS_LINUX_ARM64="v1.10.1 62a63199f9f61a6b5e5a6f58f048493db20fbc8c770014f4d903a4d97886e1bf" # betterleaks/betterleaks
PREK_DARWIN_ARM64="v0.6.1 eb5fbb30a3e66f0c574dc2aa2459151809a47c5263f9979f20a9a991036441e8" # j178/prek
PREK_LINUX_X64="v0.6.1 4b227c3b6c6d0cba663971b1e0ad5a9c10eae0cc40bf5690778201e08be5c9b5" # j178/prek
PREK_LINUX_ARM64="v0.6.1 482ae200b8da48dc75ce96cc139b70e67e3a0f8e3112c6e242cc0681906497ec" # j178/prek

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN_DIR="$ROOT/.cache/bin"
DOWNLOAD_DIR="$ROOT/.cache/downloads"

fail() {
    printf 'install-tools: %s\n' "$*" >&2
    exit 1
}

sha256_of() {
    if command -v sha256sum > /dev/null 2>&1; then
        sha256sum "$1" | cut -d' ' -f1
    elif command -v shasum > /dev/null 2>&1; then
        shasum -a 256 "$1" | cut -d' ' -f1
    else
        fail "sha256sum or shasum is required"
    fi
}

os="$(uname -s)"
arch="$(uname -m)"
case "$os/$arch" in
    Darwin/arm64)
        betterleaks_pin="$BETTERLEAKS_DARWIN_ARM64"
        betterleaks_platform=darwin_arm64
        prek_pin="$PREK_DARWIN_ARM64"
        prek_platform=aarch64-apple-darwin
        ;;
    Linux/x86_64)
        betterleaks_pin="$BETTERLEAKS_LINUX_X64"
        betterleaks_platform=linux_x64
        prek_pin="$PREK_LINUX_X64"
        prek_platform=x86_64-unknown-linux-gnu
        ;;
    Linux/aarch64 | Linux/arm64)
        betterleaks_pin="$BETTERLEAKS_LINUX_ARM64"
        betterleaks_platform=linux_arm64
        prek_pin="$PREK_LINUX_ARM64"
        prek_platform=aarch64-unknown-linux-gnu
        ;;
    *)
        fail "unsupported platform $os/$arch (supported: macOS arm64, Linux x86_64, Linux arm64)"
        ;;
esac

betterleaks_tag="${betterleaks_pin% *}"
prek_tag="${prek_pin% *}"
betterleaks_url="https://github.com/betterleaks/betterleaks/releases/download/${betterleaks_tag}/betterleaks_${betterleaks_tag#v}_${betterleaks_platform}.tar.gz"
prek_url="https://github.com/j178/prek/releases/download/${prek_tag}/prek-${prek_platform}.tar.gz"

# install_tool NAME VERSION URL SHA256
install_tool() {
    local name="$1" version="$2" url="$3" expected="$4"
    local archive="$DOWNLOAD_DIR/$name-$version.tar.gz"

    WORK_DIR="$(mktemp -d "$DOWNLOAD_DIR/.work.XXXXXXXX")"
    local work="$WORK_DIR"

    # Keep a saved archive only when it is a regular file with the pinned checksum.
    if [ -L "$archive" ] || { [ -e "$archive" ] && [ "$(sha256_of "$archive")" != "$expected" ]; }; then
        printf '%s %s: the saved archive does not match its checksum; downloading it again\n' "$name" "$version"
        rm -f "$archive"
    fi
    if [ ! -e "$archive" ]; then
        printf 'Downloading %s %s\n' "$name" "$version"
        curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
            --retry 3 --output "$work/archive.tar.gz" "$url"
        local actual
        actual="$(sha256_of "$work/archive.tar.gz")"
        if [ "$actual" != "$expected" ]; then
            fail "checksum mismatch for $name $version: expected $expected, got $actual; nothing was extracted"
        fi
        mv -f "$work/archive.tar.gz" "$archive"
    fi

    # Find the member that is the named binary: at the archive root or one directory down.
    local listing member="" count=0 entry plain dir
    listing="$(tar -tzf "$archive")"
    while IFS= read -r entry; do
        plain="${entry#./}"
        case "$plain" in
            "$name")
                member="$entry"
                count=$((count + 1))
                ;;
            */"$name")
                dir="${plain%/"$name"}"
                case "$dir" in
                    "" | . | .. | */*) ;;
                    *)
                        member="$entry"
                        count=$((count + 1))
                        ;;
                esac
                ;;
        esac
    done <<< "$listing"
    [ "$count" -eq 1 ] || fail "expected exactly one '$name' in the $name archive, found $count"

    local extract="$work/extract"
    mkdir "$extract"
    tar -xzf "$archive" -C "$extract" "$member"
    local extracted="$extract/${member#./}"
    if [ ! -f "$extracted" ] || [ -L "$extracted" ]; then
        fail "'$name' in the archive is not a regular file"
    fi

    chmod 755 "$extracted"
    mv -f "$extracted" "$BIN_DIR/$name"
    rm -rf "$work"
    WORK_DIR=""
    printf 'Installed %s %s in %s\n' "$name" "$version" "$BIN_DIR/$name"
}

cleanup() {
    if [ -n "${WORK_DIR:-}" ]; then
        rm -rf "$WORK_DIR"
    fi
}
WORK_DIR=""
trap cleanup EXIT

mkdir -p "$BIN_DIR" "$DOWNLOAD_DIR"
install_tool betterleaks "${betterleaks_tag#v}" "$betterleaks_url" "${betterleaks_pin#* }"
install_tool prek "${prek_tag#v}" "$prek_url" "${prek_pin#* }"
