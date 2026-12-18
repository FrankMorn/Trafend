# winget-pkgs publishers

`core/internal/known/publishers.txt` lists the publishers of the software in
winget's community repository (https://github.com/microsoft/winget-pkgs),
taken from winget's published source index by `scripts/winget-publishers.sh`.
Only the normalized publisher names are kept (about 12,000 lines, 150 KB).

| | |
|---|---|
| Licence | MIT, Copyright (c) Microsoft Corporation |
| Used for | the connection prompt's advice: a program signed by a known publisher, installed where software lives, is advised 建议允许 |
| Refresh | run the script; the list grows slowly, refreshing per release is enough |

The advice only helps the user decide; it never allows or blocks anything.
