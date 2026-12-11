# WinDivert

The Windows interception layer (`core/internal/platform/windivert`) uses WinDivert 2.2.2. It is not bundled into the Go code: at runtime Trafend dynamically loads `WinDivert.dll` from next to the program, and that DLL loads the `WinDivert64.sys` driver.

| Item | Value |
|---|---|
| Version | 2.2.2-A (official release https://github.com/basil00/WinDivert/releases/tag/v2.2.2) |
| Release zip SHA-256 | `63cb41763bb4b20f600b6de04e991a9c2be73279e317d4d82f237b150c5f3f15` |
| License | Dual-licensed under LGPLv3 or GPLv2; **Trafend uses it under LGPLv3** |
| Files we ship | `WinDivert.dll`, `WinDivert64.sys` (x64), `WinDivert-LICENSE.txt` (the original license text), in `app/resources/windows-amd64/` (Windows builds only), copied next to the exe when packaged |
| Driver signature | `WinDivert64.sys` has a valid Authenticode signature; `WinDivert.dll` is unsigned in the official release |

## Obligations under LGPLv3 and how we meet them

- **Dynamic linking**: Trafend loads the DLL at runtime with `LoadLibrary` (Go `windows.NewLazyDLL`). It does not link against the import library and does not compile WinDivert code in, so Trafend itself is not affected by the LGPL.
- **Replaceable by the user**: the DLL and driver sit next to the exe as separate files, so users can swap in their own build of WinDivert.
- **License text and source**: `WinDivert-LICENSE.txt` ships with the program; the source is at https://github.com/basil00/WinDivert. We do not modify WinDivert.
- The installer's and the About page's third-party notices must list WinDivert and its license (still to do before release).

## Notes

- Some antivirus software flags WinDivert, because malware uses it too. Explain this at release time.
- Do not use Portmaster's driver: it is GPLv3 and conflicts with this project's clean-room and licensing rules.
