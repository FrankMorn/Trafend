# macOS: system extension

> Built, signed (Apple Development) and running on macOS 27 (2026-12-10): the extension activates, both providers run in one process with the Go core, DNS is filtered and flows are judged per app. Developer ID signing, notarization and signed updates work (`--release`, 2026-12-12). Not yet: M0 V3, V4, V5, V6, V10.

Handoff for the next Mac session (what changed since, what to verify): [HANDOFF.md](HANDOFF.md).

| Path | What it is |
|---|---|
| `TrafendExtension/` | The system extension `<bundle>.extension.systemextension`: an `NEFilterDataProvider` and an `NEDNSProxyProvider` in one process, with the Go core (`core/bridge`, built as `build/libtrafend.a`) linked in. The Swift layer is kept thin |
| `TrafendHost/` | A stub app with Trafend.app's bundle ID. Xcode builds and signs it only to get the provisioning profiles; `scripts/build-macos.sh` hands its extension, profile and entitlements to `mygo build`, which puts the extension in `Contents/Library/SystemExtensions` and signs everything |
| `project.yml` | xcodegen spec (`Trafend.xcodeproj` is generated, not committed). macOS 15+ |
| `Signing.xcconfig` | `TRAFEND_TEAM_ID`, `TRAFEND_BUNDLE_ID`; put your values in `Signing.local.xcconfig` (not committed) |
| `../app/modules/sysext/` | MyGo native module (Swift): activates/deactivates the extension and saves the filter and DNS proxy configurations from inside Trafend.app |

## Build

```sh
scripts/build-macos.sh             # → macos/build/out.noindex/dist/darwin-arm64/Trafend.app
scripts/build-macos.sh --install   # also copies it to /Applications
```

Needs Xcode, xcodegen, Go, and an Xcode account for the team. Xcode's automatic signing registers the App IDs (Network Extension and System Extension capabilities) and makes Apple Development profiles, which only work on registered devices: register this Mac once (developer portal, or `XCODEBUILD_FLAGS=-allowProvisioningDeviceRegistration scripts/build-macos.sh`). Apple Development profiles allow `content-filter-provider` and `dns-proxy` (leave `TRAFEND_NE_SUFFIX` empty); Developer ID needs the `-systemextension` values. For other Macs, `scripts/build-macos.sh --release` archives and exports for Developer ID: Xcode makes "Team Direct" profiles (every Mac, no device list) and turns the Network Extension values into the `-systemextension` ones itself, so `TRAFEND_NE_SUFFIX` stays empty. Then `mygo build` signs with a secure timestamp, notarizes and staples the app, makes and notarizes the disk image, and signs the update files (archive, deltas, `update-darwin-arm64.json`) with the key of `mygo keygen` (see `scripts/build-macos.sh`). `--release --upload` puts them in a draft GitHub release; publishing it makes installed copies offer the update. Notarizing needs a notarytool keychain profile, made once: `xcrun notarytool store-credentials trafend --apple-id <Apple ID> --team-id <team>` (an app-specific password from appleid.apple.com; another name in `TRAFEND_NOTARY_PROFILE`).

`NEMachServiceName` must start with an App Group of the extension, so both targets keep `<TeamID>.<bundle ID>` as an App Group, though nothing is stored there.

`TRAFEND_BUNDLE_ID` must equal `identifier` in `app/mygo.json`.

MyGo 0.11.1 only embeds app extensions (`.appex`). `third_party/mygo/macos-system-extensions.patch` adds system extensions (proposed upstream as egoist/mygo#3458); the build script builds a patched `mygo` command from it into `build/out.noindex/mygo-cli`. Since `mygo build` makes the whole signed bundle, its update archives (`mygo.Updater`) hold the extension too.

## Run

Open `/Applications/Trafend.app` and press 开启真实拦截 on the overview page, or `Trafend.app/Contents/MacOS/Trafend -sysext activate|deactivate|status`. macOS asks to allow the extension (System Settings → General → Login Items & Extensions → Network Extensions), then to allow filtering network content. When the extension's core answers, the app restarts and connects to it. Until then the app runs a built-in core on the simulator.

The core's data, log (`Data/core.log`) and API socket (`api.sock`) are in `/Library/Application Support/Trafend`. The extension runs as root, so an App Group container would be root's own; the socket accepts only clients signed by the same team (audit token + code signature check).

## Flow mapping

| Apple callback | Go (core/bridge) |
|---|---|
| `handleNewFlow` | `TrafendNewFlow(json)`: 0 allow, 1 drop, 2 pause. A paused flow is released by `resumeFlow(_:with:)` when the core calls back; a decision that arrives before the pause is returned is applied directly. TCP may stay paused indefinitely, UDP for 10 s |
| `handle(_ report:)` statistics | `TrafendFlowStats(id, in, out)`, cumulative (`statisticsReportFrequency = .medium`) |
| `handle(_ report:)` flow closed | `TrafendFlowClosed(id)` |
| DNS proxy datagram or stream | `TrafendDNSQuery(raw, procJSON)` |

Failure policy (design §5.2): if the core is not running, flows are allowed and DNS queries are forwarded unfiltered to the servers in `/etc/resolv.conf`. Flows of processes signed by our own team are marked `self`.
