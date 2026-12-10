# Block list sources

Checked before use (design §4.5). Only permissive sources are used; GPL
lists (AdGuard, HaGeZi) are not.

| Category | Source | URL | Licence | Status |
|---|---|---|---|---|
| Malicious sites | URLhaus, via malware-filter's `urlhaus-filter` | https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts.txt | URLhaus data CC0; the repository's own code is MIT | In use. abuse.ch retired its keyless exports on 2026-10-21 (they return HTTP 410). Switch to the official export with an Auth-Key before release |
| Ads and tracking | StevenBlack hosts (base) | https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts | MIT | In use. The upstream sub-lists still need checking |
| Adult content | StevenBlack porn-only | https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/porn-only/hosts | MIT | In use, off by default. Same caveat as above |
| Fixes for wrong blocks | Trafend's own list (`core/internal/lists.Fixes`) | — | Our own | In use |
| Phishing | Phishing Army | — | Not checked | Not used |
