#!/bin/bash
# Builds Trafend for Windows (x64) on any system, cross-compiled:
#
#   dist-windows/windows-amd64/trafend-setup-<version>-amd64.exe
#     the installer: per user, into %LOCALAPPDATA%\Programs\Trafend, with a
#     Start menu entry and an uninstaller. The TrafendCore service, which
#     intercepts for real, is installed later from the app (one UAC prompt).
#   trafend-<version>-windows-amd64.tar.gz, update-windows-amd64.json
#     the signed update that installed copies update from (app/updates.go),
#     made when the update signing key is there. After an update the app
#     finds the service outdated and offers to update it (one UAC prompt).
#
# Nothing is Authenticode-signed: SmartScreen warns about the installer
# ("More info" > "Run anyway") until windows.certificate or
# windows.signCommand in app/mygo.json signs it.
#
# Usage: scripts/build-windows.sh [--upload]
#   --upload  put the installer and the update files in the GitHub release
#             v<version> of updates.github: a new draft, or the existing
#             release of that version (the macOS build's), whose files stay.
#             A published release serves the update at once. The install
#             scripts that mygo adds are removed again, and SHA256SUMS
#             lists every file of the release.
#
# Needs Go and NSIS's makensis (macOS: brew install makensis; on Windows
# mygo downloads NSIS). The update signing key of `mygo keygen` is read
# from ~/Library/Application Support/mygo/update-keys/mygo-update.key, or
# the file TRAFEND_UPDATE_KEY names; --upload needs it.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
out="$root/dist-windows"
mygo_version=v0.11.1
upload=0
for a in "$@"; do
	case "$a" in
	--upload) upload=1 ;;
	*) echo "usage: $0 [--upload]" >&2; exit 2 ;;
	esac
done

if ! command -v makensis >/dev/null && [[ "$(uname -s)" != MINGW* && "$(uname -s)" != MSYS* ]]; then
	echo "makensis not found: install NSIS (macOS: brew install makensis)" >&2
	exit 1
fi

config_dir="$HOME/Library/Application Support"
[[ "$(uname -s)" == Linux ]] && config_dir="${XDG_CONFIG_HOME:-$HOME/.config}"
keyfile="${TRAFEND_UPDATE_KEY:-$config_dir/mygo/update-keys/mygo-update.key}"
if [[ -z "${MYGO_UPDATER_PRIVATE_KEY:-}" ]]; then
	if [[ -f "$keyfile" ]]; then
		export MYGO_UPDATER_PRIVATE_KEY="$(cat "$keyfile")"
	elif (( upload )); then
		echo "no update signing key at $keyfile (mygo keygen; TRAFEND_UPDATE_KEY)" >&2
		exit 1
	else
		echo "==> no update signing key at $keyfile: building the installer only"
	fi
fi

# trim_release tidies the release of the version: mygo -upload also adds
# install scripts, which Trafend does not use, and a SHA256SUMS of this
# build's files, rewritten here from the digests GitHub keeps of every file
# of the release, so it covers the other platform's too.
trim_release() {
	local version repo sums
	version="$(sed -n 's/.*"version": *"\([^"]*\)".*/\1/p' "$root/app/mygo.json" | head -1)"
	repo="$(sed -n 's/.*"github": *"\([^"]*\)".*/\1/p' "$root/app/mygo.json" | head -1)"
	for f in install.sh install.ps1; do
		gh release delete-asset "v$version" "$f" --repo "$repo" -y >/dev/null 2>&1 || true
	done
	sums="$(mktemp -d)/SHA256SUMS"
	gh api "repos/$repo/releases/tags/v$version" \
		-q '.assets[] | select(.name != "SHA256SUMS") | "\(.digest | ltrimstr("sha256:"))  \(.name)"' > "$sums"
	gh release upload "v$version" "$sums" --repo "$repo" --clobber >/dev/null
	echo "    release v$version: $(gh release view "v$version" --repo "$repo" --json assets -q '[.assets[].name]|join(", ")')"
}

flags=()
(( upload )) && flags=(-upload)
echo "==> mygo $mygo_version: windows/amd64"
cd "$root/app"
rm -rf "$out"
GOTOOLCHAIN=auto GOFLAGS=-mod=mod go run "github.com/egoist/mygo/cmd/mygo@$mygo_version" \
	build -platform windows/amd64 ${flags[@]+"${flags[@]}"} -o "$out"
echo "    ok: $(ls "$out"/windows-amd64/*setup*.exe)"
if (( upload )); then trim_release; fi
