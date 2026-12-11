#!/bin/bash
# Builds Trafend.app for macOS with the system extension inside:
#
#   1. Xcode builds TrafendExtension (Go core linked in) and the stub host
#      app, signed automatically, which gets both provisioning profiles.
#   2. mygo builds the real app (app/), with the same bundle ID.
#   3. The extension and the host's profile go into Trafend.app, which is
#      signed again with the host's entitlements.
#
# Every build gets a new build number (CFBundleVersion of the extension), so
# macOS replaces a running extension with it: Trafend asks for activation at
# launch when protection is on, which updates without asking the user.
#
# Usage: scripts/build-macos.sh [--install] [--release]
#   --install  copy the result to /Applications (macOS only activates
#              system extensions of apps there)
#   --release  for other Macs: Developer ID signing (Xcode makes Developer
#              ID profiles; the Network Extension values get the
#              -systemextension suffix), a secure timestamp, then
#              notarization, stapling and Trafend.dmg. Notarizing needs a
#              notarytool keychain profile, made once with
#                xcrun notarytool store-credentials trafend \
#                  --apple-id you@example.com --team-id TEAMID
#              (an app-specific password from appleid.apple.com); another
#              name goes in TRAFEND_NOTARY_PROFILE. Without one the signed
#              app is left unnotarized.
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
for a in "$@"; do
	case "$a" in
	--install) install=1 ;;
	--release) release=1 ;;
	*) echo "usage: $0 [--install] [--release]" >&2; exit 2 ;;
	esac
done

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
if (( release )); then
	# archive, then export for Developer ID: Xcode signs both with the
	# Developer ID certificate and Developer ID profiles
	rm -rf "$out/Trafend.xcarchive" "$out/export"
	xcodebuild -project Trafend.xcodeproj -scheme TrafendHost -configuration Release \
		-derivedDataPath "$out/dd" -archivePath "$out/Trafend.xcarchive" -allowProvisioningUpdates ${XCODEBUILD_FLAGS:-} \
		CURRENT_PROJECT_VERSION="$build_no" archive -quiet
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
		CURRENT_PROJECT_VERSION="$build_no" build -quiet
	host="$out/dd/Build/Products/Release/TrafendHost.app"
fi
ext="$(ls -d "$host"/Contents/Library/SystemExtensions/*.systemextension)"
identity="$(codesign -dvv "$host" 2>&1 | sed -n 's/^Authority=//p' | head -1)"
echo "    signed by: $identity"
if (( release )) && [[ "$identity" != "Developer ID Application:"* ]]; then
	echo "the export was not signed with Developer ID ($identity)" >&2
	exit 1
fi
timestamp="--timestamp=none"
(( release )) && timestamp="--timestamp"

echo "==> mygo: Trafend.app"
cd "$root/app"
rm -rf "$out/dist"
go run github.com/egoist/mygo/cmd/mygo@v0.10.0 build -platform darwin/arm64 -skip-dmg -skip-notarize \
	-sign "$identity" -o "$out/dist"
app="$(find "$out/dist" -maxdepth 2 -name "*.app" -type d | head -1)"

echo "==> package: extension + profile into $(basename "$app")"
mkdir -p "$app/Contents/Library/SystemExtensions"
rm -rf "$app/Contents/Library/SystemExtensions/"*
ditto "$ext" "$app/Contents/Library/SystemExtensions/$(basename "$ext")"
cp "$host/Contents/embedded.provisionprofile" "$app/Contents/embedded.provisionprofile"
codesign -d --entitlements - --xml "$host" > "$out/app.entitlements" 2>/dev/null
codesign --force --options runtime $timestamp --entitlements "$out/app.entitlements" \
	--sign "$identity" "$app"
codesign --verify --strict --deep "$app"
echo "    ok: $app"

if (( release )); then
	profile="${TRAFEND_NOTARY_PROFILE:-trafend}"
	if ! xcrun notarytool history --keychain-profile "$profile" >/dev/null 2>&1; then
		echo "==> not notarized: no notarytool keychain profile \"$profile\". Make one with"
		echo "    xcrun notarytool store-credentials $profile --apple-id <Apple ID> --team-id $team"
		echo "    then run this again. The signed app is $app"
	else
		echo "==> notarize: $(basename "$app")"
		ditto -c -k --keepParent "$app" "$out/notarize.zip"
		xcrun notarytool submit "$out/notarize.zip" --keychain-profile "$profile" --wait
		xcrun stapler staple "$app"
		echo "==> dmg"
		dmg="$out/Trafend.dmg"
		rm -rf "$out/dmg" "$dmg"
		mkdir -p "$out/dmg"
		ditto "$app" "$out/dmg/$(basename "$app")"
		ln -s /Applications "$out/dmg/Applications"
		hdiutil create -quiet -volname Trafend -srcfolder "$out/dmg" -format UDZO "$dmg"
		codesign --sign "$identity" --timestamp "$dmg"
		xcrun notarytool submit "$dmg" --keychain-profile "$profile" --wait
		xcrun stapler staple "$dmg"
		spctl --assess --type open --context context:primary-signature -v "$dmg"
		spctl --assess --type execute -v "$app"
		echo "    ok: $dmg"
	fi
fi

if (( install )); then
	echo "==> install: /Applications/$(basename "$app")"
	osascript -e 'quit app "Trafend"' 2>/dev/null || true
	rm -rf "/Applications/$(basename "$app")"
	ditto "$app" "/Applications/$(basename "$app")"
	echo "    open it and press 开启真实拦截, or run:"
	echo "    \"/Applications/$(basename "$app")/Contents/MacOS/$(ls "$app/Contents/MacOS" | head -1)\" -sysext activate"
fi
