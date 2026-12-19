#!/bin/bash
# Builds Trafend.app for macOS with the system extension inside:
#
#   1. Xcode builds TrafendExtension (Go core linked in) and the stub host
#      app, signed automatically, which gets both provisioning profiles.
#   2. mygo builds the real app (app/), with the same bundle ID, the
#      extension in Contents/Library/SystemExtensions and the host's profile
#      and entitlements, and signs it all. MyGo 0.11.1 only embeds app
#      extensions (.appex): third_party/mygo/macos-system-extensions.patch
#      adds system extensions (upstream: egoist/mygo#3458), so this builds
#      a patched mygo command. Because mygo build makes the whole bundle,
#      its update archives (mygo.Updater) hold the extension too.
#
# Every build gets a new build number (CFBundleVersion of the extension), so
# macOS replaces a running extension with it: Trafend asks for activation at
# launch when protection is on, which updates without asking the user.
#
# Usage: scripts/build-macos.sh [--install] [--release [--upload]]
#   --install  copy the result to /Applications (macOS only activates
#              system extensions of apps there)
#   --release  for other Macs: Developer ID signing (Xcode makes Developer
#              ID profiles; the Network Extension values get the
#              -systemextension suffix), then mygo notarizes and staples
#              the app, makes the disk image and notarizes it, and signs the
#              update (archive, deltas, update-darwin-arm64.json) that
#              installed copies update from (app/updates.go). It needs:
#              - a notarytool keychain profile, made once with
#                  xcrun notarytool store-credentials trafend \
#                    --apple-id you@example.com --team-id TEAMID
#                (an app-specific password from appleid.apple.com; another
#                name goes in TRAFEND_NOTARY_PROFILE);
#              - the update signing key of `mygo keygen`, by default in
#                ~/Library/Application Support/mygo/update-keys/mygo-update.key
#                (TRAFEND_UPDATE_KEY names another file). It must match
#                updates.publicKey in app/mygo.json: keep a copy, installed
#                apps take no update signed with another.
#   --upload   with --release: put the disk image and the update files in a
#              draft GitHub release v<version> of updates.github (gh must be
#              signed in). Publishing the draft makes installed apps update.
#              The install script that mygo adds is removed again, and
#              SHA256SUMS lists every file of the release.
#
# Settings: macos/Signing.local.xcconfig (TRAFEND_TEAM_ID, TRAFEND_BUNDLE_ID);
# TRAFEND_BUNDLE_ID must equal "identifier" in app/mygo.json.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
here="$root/macos"
# Products go into a .noindex folder: Spotlight skips it, so the only
# Trafend it offers is the one in /Applications (the only one macOS will
# activate the extension of).
out="$here/build/out.noindex"
install=0
release=0
upload=0
for a in "$@"; do
	case "$a" in
	--install) install=1 ;;
	--release) release=1 ;;
	--upload) upload=1 ;;
	*) echo "usage: $0 [--install] [--release [--upload]]" >&2; exit 2 ;;
	esac
done
(( upload && !release )) && { echo "--upload needs --release" >&2; exit 2; }
if (( release )); then
	profile="${TRAFEND_NOTARY_PROFILE:-trafend}"
	xcrun notarytool history --keychain-profile "$profile" >/dev/null 2>&1 || {
		echo "no notarytool keychain profile \"$profile\": make one with" >&2
		echo "  xcrun notarytool store-credentials $profile --apple-id <Apple ID> --team-id <team>" >&2
		exit 1
	}
	keyfile="${TRAFEND_UPDATE_KEY:-$HOME/Library/Application Support/mygo/update-keys/mygo-update.key}"
	[[ -f "$keyfile" ]] || { echo "no update signing key at $keyfile (mygo keygen; TRAFEND_UPDATE_KEY)" >&2; exit 1; }
	export MYGO_UPDATER_PRIVATE_KEY="$(cat "$keyfile")"
fi

setting() { # value of a key in the xcconfig files (local wins)
	local v=""
	for f in "$here/Signing.xcconfig" "$here/Signing.local.xcconfig"; do
		[[ -f "$f" ]] || continue
		local line
		line="$(grep -E "^[[:space:]]*$1[[:space:]]*=" "$f" | tail -1 || true)"
		[[ -n "$line" ]] && v="$(echo "${line#*=}" | xargs)"
	done
	echo "$v"
}
team="$(setting TRAFEND_TEAM_ID)"
bundle="$(setting TRAFEND_BUNDLE_ID)"
[[ -n "$team" ]] || { echo "set TRAFEND_TEAM_ID in macos/Signing.local.xcconfig" >&2; exit 1; }
appid="$(plutil -extract identifier raw "$root/app/mygo.json")"
[[ "$appid" == "$bundle" ]] || { echo "app/mygo.json identifier ($appid) != TRAFEND_BUNDLE_ID ($bundle)" >&2; exit 1; }

echo "==> Xcode: extension + host ($bundle, team $team)"
cd "$here"
xcodegen generate --quiet
build_no="$(date +%Y%m%d%H%M)"
# the extension shows in System Settings with the app's version
version="$(plutil -extract version raw "$root/app/mygo.json")"
if (( release )); then
	# archive, then export for Developer ID: Xcode signs both with the
	# Developer ID certificate and Developer ID profiles
	rm -rf "$out/Trafend.xcarchive" "$out/export"
	xcodebuild -project Trafend.xcodeproj -scheme TrafendHost -configuration Release \
		-derivedDataPath "$out/dd" -archivePath "$out/Trafend.xcarchive" -allowProvisioningUpdates ${XCODEBUILD_FLAGS:-} \
		MARKETING_VERSION="$version" CURRENT_PROJECT_VERSION="$build_no" archive -quiet
	cat > "$out/ExportOptions.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
	<key>method</key><string>developer-id</string>
	<key>signingStyle</key><string>automatic</string>
	<key>teamID</key><string>$team</string>
</dict></plist>
PLIST
	xcodebuild -exportArchive -archivePath "$out/Trafend.xcarchive" -exportPath "$out/export" \
		-exportOptionsPlist "$out/ExportOptions.plist" -allowProvisioningUpdates -quiet
	host="$out/export/TrafendHost.app"
else
	xcodebuild -project Trafend.xcodeproj -scheme TrafendHost -configuration Release \
		-derivedDataPath "$out/dd" -allowProvisioningUpdates ${XCODEBUILD_FLAGS:-} \
		MARKETING_VERSION="$version" CURRENT_PROJECT_VERSION="$build_no" build -quiet
	host="$out/dd/Build/Products/Release/TrafendHost.app"
fi
ext="$(ls -d "$host"/Contents/Library/SystemExtensions/*.systemextension)"
identity="$(codesign -dvv "$host" 2>&1 | sed -n 's/^Authority=//p' | head -1)"
echo "    signed by: $identity"
if (( release )) && [[ "$identity" != "Developer ID Application:"* ]]; then
	echo "the export was not signed with Developer ID ($identity)" >&2
	exit 1
fi
mygo_version=v0.11.1
patch="$root/third_party/mygo/macos-system-extensions.patch"
mygo="$out/mygo-cli/mygo"
stamp="$mygo_version $(shasum -a 256 "$patch" | cut -d' ' -f1)"
if [[ ! -x "$mygo" || "$(cat "$out/mygo-cli/stamp" 2>/dev/null)" != "$stamp" ]]; then
	echo "==> mygo $mygo_version + $(basename "$patch")"
	src="$(cd "$root/app" && go mod download -json "github.com/egoist/mygo@$mygo_version" | sed -n 's/^[[:space:]]*"Dir": "\(.*\)",$/\1/p')"
	rm -rf "$out/mygo-cli"
	mkdir -p "$out/mygo-cli"
	cp -R "$src" "$out/mygo-cli/src"
	chmod -R u+w "$out/mygo-cli/src"
	patch -s -p1 -d "$out/mygo-cli/src" < "$patch"
	(cd "$out/mygo-cli/src" && go build -o "$mygo" ./cmd/mygo)
	echo "$stamp" > "$out/mygo-cli/stamp"
fi

echo "==> mygo: Trafend.app"
# What Xcode made for this build goes to mygo through macos.extensions,
# provisioningProfile and entitlements, added to app/mygo.json for the
# build only (mygo dev would need a signing identity with a profile).
stage="$out/stage"
rm -rf "$stage"
mkdir -p "$stage"
ditto "$ext" "$stage/$(basename "$ext")"
cp "$host/Contents/embedded.provisionprofile" "$stage/app.provisionprofile"
codesign -d --entitlements - --xml "$host" > "$stage/app.entitlements" 2>/dev/null
config="$root/app/mygo.json"
cp "$config" "$stage/mygo.json"
trap 'cp "$stage/mygo.json" "$config"' EXIT
plutil -insert macos.provisioningProfile -string "$stage/app.provisionprofile" "$config"
plutil -insert macos.entitlements -string "$stage/app.entitlements" "$config"
plutil -insert macos.extensions -json "[{\"path\": \"$stage/$(basename "$ext")\"}]" "$config"
flags=(-skip-dmg -skip-notarize)
if (( release )); then
	plutil -insert macos.notarize -json "{\"keychainProfile\": \"$profile\"}" "$config"
	flags=()
	(( upload )) && flags=(-upload)
fi
cd "$root/app"
rm -rf "$out/dist"
"$mygo" build -platform darwin/arm64 ${flags[@]+"${flags[@]}"} -sign "$identity" -o "$out/dist"
cp "$stage/mygo.json" "$config"
trap - EXIT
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
	# gh release view, not the API by tag: that does not find a draft
	gh release view "v$version" --repo "$repo" --json assets \
		-q '.assets[] | select(.name != "SHA256SUMS") | "\(.digest | ltrimstr("sha256:"))  \(.name)"' > "$sums"
	gh release upload "v$version" "$sums" --repo "$repo" --clobber >/dev/null
	echo "    release v$version: $(gh release view "v$version" --repo "$repo" --json assets -q '[.assets[].name]|join(", ")')"
}
if (( upload )); then trim_release; fi
app="$(find "$out/dist" -maxdepth 2 -name "*.app" -type d | head -1)"
codesign --verify --strict --deep "$app"
echo "    ok: $app"

if (( release )); then
	dmg="$(find "$out/dist" -maxdepth 2 -name "*.dmg" | head -1)"
	spctl --assess --type execute -v "$app"
	spctl --assess --type open --context context:primary-signature -v "$dmg"
	echo "    ok: $dmg"
	ls "$(dirname "$app")" | sed 's/^/    /'
fi

if (( install )); then
	echo "==> install: /Applications/$(basename "$app")"
	osascript -e 'quit app "Trafend"' 2>/dev/null || true
	rm -rf "/Applications/$(basename "$app")"
	ditto "$app" "/Applications/$(basename "$app")"
	echo "    open it and press 开启真实拦截, or run:"
	echo "    \"/Applications/$(basename "$app")/Contents/MacOS/$(ls "$app/Contents/MacOS" | head -1)\" -sysext activate"
fi

# The build leaves copies of the app (Xcode's TrafendHost.app, mygo's
# staging and output) that share its bundle identifier. Launch Services
# registers them, may pick one of them over /Applications/Trafend.app, and
# then Launchpad and the Apps view leave Trafend out: forget them all.
lsregister=/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister
find "$out" -name "*.app" -type d -prune -print0 | while IFS= read -r -d '' a; do
	"$lsregister" -u "$a" 2>/dev/null || true
done
