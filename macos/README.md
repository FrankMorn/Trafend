# macOS: system extension and activation helper

> **Not built yet.** These sources were written on Windows and have never been compiled, signed or run. They are what M0 V1, V2, V3, V4, V7, V8 and V10 have to prove (design §11). Until then, treat this as a draft.

| Folder | What it is |
|---|---|
| `TrafendExtension/` | The system extension, `TrafendExtension.systemextension`. It holds a `NEFilterDataProvider` and a `NEDNSProxyProvider` with the Go core linked in as `libtrafend.a`, built from `core/bridge`. The Swift layer is kept thin |
| `TrafendActivator/` | A small command-line helper bundled in the app. It submits the `OSSystemExtensionRequest` and enables the filter and the DNS proxy configuration. The MyGo app runs it with `activate` or `deactivate` |

## Build (outline)

```sh
cd core && CGO_ENABLED=1 GOOS=darwin GOARCH=arm64 go build -buildmode=c-archive -o ../macos/build/libtrafend.a ./bridge
# Xcode: a System Extension target (bundle ID <prefix>.trafend.extension) linking libtrafend.a + libbsm,
# with Bridging-Header.h importing libtrafend.h; entitlements below.
```

The entitlements are in `TrafendExtension.entitlements`:

- `com.apple.developer.networking.networkextension` with the values `content-filter-provider-systemextension` and `dns-proxy-systemextension`
- `com.apple.security.application-groups` with the value `<TeamID>.trafend`. The API socket lives in this group's container

The bundle ID prefix and the App Group ID are still open (design §13, item 5). They are marked `TEAMID` / `com.example` here.

## Flow mapping

| Apple callback | Go (core/bridge) |
|---|---|
| `handleNewFlow` | `TrafendNewFlow(json)`, which returns 0 allow, 1 drop or 2 pause. Pause holds the flow, and `resumeFlow(_:with:)` releases it when the core calls back |
| `handle(_ report:)` for statistics | `TrafendFlowStats(id, in, out)`, cumulative |
| `handle(_ report:)` for flow closed | `TrafendFlowClosed(id)` |
| DNS proxy datagram or stream | `TrafendDNSQuery(raw, procJSON)` |

Failure policy (design §5.2): if the core is not running, or `TrafendNewFlow` cannot parse a flow, the flow is allowed.
