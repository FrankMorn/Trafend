# Trafend

An app-level firewall for everyday users, for Windows and macOS. The design is in [docs/design/00-trafend-design.md](docs/design/00-trafend-design.md). Clean-room rules: [docs/design/README.md](docs/design/README.md). The Windows service, the data folder and the catalog: [docs/dev.md](docs/dev.md).

| Folder | Contents | Status |
|---|---|---|
| `core/` | Go core: DNS engine, block lists, decision pipeline, app identification, prompts, connection log and statistics, status and self-check, local API, platform abstraction plus simulator | Done. Unit tests and end-to-end tests pass. Ran for real on Windows with Cloudflare DoT and the real lists |
| `core/bridge/` | cgo c-archive bridge linked into the macOS system extension | Built and running in the extension |
| `macos/` | Swift system extension (content filter plus DNS proxy), Xcode project (xcodegen) and signing settings | Built, signed for development and running on macOS. Developer ID and notarization still to do |
| `scripts/` | `build-macos.sh`: builds Trafend.app with the system extension inside | Works with Apple Development signing |
| `app/` | MyGo + lobe-mygo main program: overview, apps, log, settings, prompt dialog, record details, welcome page, menu bar, notifications, launch at login | Done. UI end-to-end tests pass against a real core |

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
