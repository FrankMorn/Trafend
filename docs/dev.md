# Developing Trafend

How to run, test and build Trafend, then the Windows service, the data folder and the catalog. The macOS build with the system extension is in [macos/README.md](../macos/README.md).

## Running it (development mode, any OS)

```sh
# Option 1: start the app directly. If no core is running, it starts a built-in core with simulated app traffic
cd app && go run .

# Option 2: run the core on its own, then the app connects to it
cd core && go run ./cmd/trafend-core -simulate 300ms        # local DNS on 127.0.0.1:5353, API on a random port
go run ./cmd/trafendctl status.get                          # call the API from the command line
go run ./cmd/trafendctl watch log                           # watch new log entries
```

To use the core as a real DNS filter, point the system DNS at `127.0.0.1` (port 53 needs `-dns 127.0.0.1:53` and administrator rights).

## Building a release package

```sh
cd app && go run ./tools/genicon          # regenerate resources/icon.png from brand/logo-on-dark.svg
cd app && go run github.com/egoist/mygo/cmd/mygo@v0.11.1 build
```

The output is in `app/dist/`: on Windows, `Trafend.exe` (with the icon embedded) plus an installer; on macOS it is the .app, but without the system extension: use `scripts/build-macos.sh` for a Trafend.app that really filters (see macos/README.md). A plain `go build` does not embed the icon.

The built-in core no longer generates random traffic. Trigger simulated connections by hand from Settings or from the tray menu under "模拟联网"; `-simulate 400ms` brings the random traffic back.

## Tests

```sh
cd core && go test ./...
cd app && go test .                   # starts a real core with simulated traffic and drives every page headlessly
cd app && SNAP=<dir> go test -run TestSnapshots .   # screenshots of every page in light and dark mode
```

The README's pictures come from the headless renderer too. `cd app && README_MEDIA=../docs/media go test -run TestReadmeMedia .` (on a Mac) writes `home-*`, `prompt-*` and `flow-*`: it simulates apps installed on that Mac (`readmeApps`: Safari, Chrome, WeChat, 腾讯会议, VS Code, Edge, Music, Docker) and shows their real icons. `agents-*` and `privacy-*` are `SNAP` shots (`agents` cropped to 720 px high, `privacy-risk` cropped to the first behaviour finding).

## Code layout

| Path | What it is |
|---|---|
| `core/pkg/engine` | The engine: starts every part in order and serves the local API |
| `core/pkg/apitypes`, `core/pkg/client` | The API's types and its Go client, used by the app and trafendctl |
| `core/internal/*` | One package per job: `dns`, `lists`, `verdict` (the decision pipeline), `apps`, `netlog`, `privacy`, `risk`, `known` (what programs and agents are), `catalog` (the data that changes), `platform/winfw` (Windows interception: WFP filters, ETW connection events) |
| `core/cmd` | `trafend-core` (the core on its own), `trafendctl` (call the API), `catalogtool` (manifest and signing for the catalog) |
| `app/` | The MyGo program: every page, the tray, notifications, and on Windows the TrafendCore service |
| `app/brand/` | Logo and wordmark, with their licence notes |
| macOS | `macos/` (Xcode project: system extension and host), `app/modules/sysext/` (activating the extension from the app), `core/bridge/` (the C interface the extension calls), `scripts/build-macos.sh`. See [macos/README.md](../macos/README.md) |

## Go settings

The app module points at `../core` with a `replace`. Build it with `GOTOOLCHAIN=auto GOFLAGS=-mod=mod`. Do not add a `go.work`: workspace mode refuses `-mod=mod`.

## The Windows service

On Windows the core runs as the **TrafendCore** service (shown as "Trafend 防火墙"). Its data folder is `C:\ProgramData\Trafend`.

The data folder has a protected ACL:
- SYSTEM and Administrators have full control;
- Users can only read;
- the owner is Administrators.

The service sets this at every start (`app/acl_windows.go`).

`scripts/build-windows.sh` builds the Windows installer and the signed update on any system (cross-compiled; needs `makensis`, `brew install makensis` on a Mac); `--upload` adds them to the GitHub release of the version. See the script's header.

To install or update the service from a fresh build:

```powershell
cd app; $env:GOTOOLCHAIN='auto'; $env:GOFLAGS='-mod=mod'
go run github.com/egoist/mygo/cmd/mygo@v0.11.1 build -o dist-next
Start-Process dist-next\windows-amd64\Trafend.exe -ArgumentList '-install-service' -Verb RunAs -Wait
```

The app's settings page does the same through a UAC prompt. `-uninstall-service` removes the service.

To call the running service:

```sh
cd core && go run ./cmd/trafendctl -data 'C:\ProgramData\Trafend' status.get
```

## The catalog

The data that changes lives in `core/internal/catalog/data/` and is built into the program. Each file is read and checked by its own package; if any part fails, all of them fall back to the built-in copy.

| File | What it holds | Read by |
|---|---|---|
| `agents.json` | Coding agents: their programs, model APIs and their own reports (each with evidence) | `known` |
| `lists.json` | Block list sources with mirrors and licences, and the domains kept unblocked ("修正误拦") | `lists` |
| `privacy.json` | Monitoring, management and remote-control software for the privacy check, and HTTPS-inspecting products | `privacy` |
| `dns.json` | Encrypted DNS presets, the resolvers apps use to bypass system DNS, connectivity checks | `dns`, `verdict` |
| `apps.json` | Toolchains, package registries, VPN clients, browsers, ordinary and desktop apps, system services | `known` |

To change the catalog:

1. Edit the JSON. Each file's `about` field explains its fields.
2. Refresh the manifest with `cd core && go run ./cmd/catalogtool manifest`. This updates the SHA-256 of each file and bumps the version when anything changed. The built-in catalog refuses to load if the manifest does not match.
3. Run `go test ./...`. Every loader has a test for bad input.

A newer catalog can also be put in `DATA/catalog/`, as `manifest.json`, `manifest.sig` and the files. The core uses it only when:
- `manifest.sig` is signed with the release key;
- every file matches the manifest;
- its version is newer than the built-in one.

There is no release key yet (`catalog.PublicKey` is empty), so only the built-in catalog is used. To try an edited catalog without signing it, run `trafend-core -catalog-unsigned`.

`catalogtool keygen -key F` makes a key pair and `catalogtool sign -key F` signs a manifest.

## UI screenshots

Do not take screenshots of the running app. Render the pages headlessly:

```sh
cd app && SNAP=<dir> go test -run TestSnapshots .
```
