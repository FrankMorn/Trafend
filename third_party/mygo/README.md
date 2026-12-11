# MyGo patch

`macos-system-extensions.patch` applies to `github.com/egoist/mygo` v0.11.1 (the `cmd/mygo` command only; the library the app links is unchanged). It lets `macos.extensions` take a `.systemextension`, which `mygo build` copies into `Contents/Library/SystemExtensions` and signs before the app, keeping its entitlements and its provisioning profile.

`scripts/build-macos.sh` builds the patched command. Upstream: https://github.com/egoist/mygo/issues/3458. Drop the patch once a MyGo release does this.

To change it: copy the module (`go mod download -json github.com/egoist/mygo@v0.11.1` gives its Dir) somewhere writable, `git init` it, apply the patch, edit, run `go test ./cmd/mygo`, and write `git diff` back here.
