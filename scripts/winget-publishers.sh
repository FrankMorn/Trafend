#!/usr/bin/env bash
# Refreshes core/internal/known/publishers.txt: the publishers of the
# software in winget's community repository (github.com/microsoft/winget-pkgs,
# MIT), as winget normalizes them ("Docker Inc." → docker). A program signed
# by one of them is published through that official channel.
# Needs curl, unzip and sqlite3.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
curl -fsSL -o "$tmp/source2.msix" https://cdn.winget.microsoft.com/cache/source2.msix
unzip -q "$tmp/source2.msix" Public/index.db -d "$tmp"
out=core/internal/known/publishers.txt
{
  echo "# winget-pkgs publishers, $(date -u +%Y-%m-%d). github.com/microsoft/winget-pkgs, MIT License, Copyright (c) Microsoft Corporation"
  sqlite3 "$tmp/Public/index.db" \
    "SELECT DISTINCT norm_publisher FROM norm_publishers2 WHERE length(norm_publisher) >= 3 ORDER BY 1"
} > "$out"
echo "$(($(wc -l < "$out") - 1)) publishers → $out"
