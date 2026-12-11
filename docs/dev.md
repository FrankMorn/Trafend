# Developing Trafend

How to run, test and build is in the [README](../README.md). This page covers what it does not: the Windows service, the data folder and the catalog.

## Code layout

| Path | What it is |
|---|---|
| `core/pkg/engine` | The engine: starts every part in order and serves the local API |
| `core/pkg/apitypes`, `core/pkg/client` | The API's types and its Go client, used by the app and trafendctl |
| `core/internal/*` | One package per job: `dns`, `lists`, `verdict` (the decision pipeline), `apps`, `netlog`, `privacy`, `risk`, `known` (what programs and agents are), `catalog` (the data that changes), `platform/windivert` (Windows interception) |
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
