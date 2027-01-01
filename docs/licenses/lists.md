# Block list sources

Checked before use (design §4.5). Only permissive sources are used; GPL
lists (AdGuard, HaGeZi) are not.

| Category | Source | URL | Licence | Status |
|---|---|---|---|---|
| Malicious sites | URLhaus, via malware-filter's `urlhaus-filter` | https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts.txt | URLhaus data CC0; the repository's own code is MIT | In use. abuse.ch retired its keyless exports on 2026-10-21 (they return HTTP 410). Switch to the official export with an Auth-Key before release |
| Ads and tracking | StevenBlack hosts (base) | https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts | MIT | In use. The upstream sub-lists still need checking |
| Adult content | StevenBlack porn-only | https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/porn-only/hosts | MIT | In use, off by default. Same caveat as above |
| Fixes for wrong blocks | Trafend's own list (`core/internal/lists.Fixes`) | — | Our own | In use |
| Phishing and scam | Phishing.Database, `phishing-domains-ACTIVE.txt` (checked daily to still resolve) | https://phish.co.za/latest/phishing-domains-ACTIVE.txt (the project's own site; the repository split the file in December 2026), with its first part (about 95%) on jsDelivr as the mirror | MIT | In use since 2026-12-11, counted as malicious sites. About 390,000 domains. A few popular sites are on it by mistake (amazon.ie, gravatar.com, pastebin.com and others), so it is guarded by the popular-site list below |
| Popular sites (guard) | Tranco list `8PNVV`, top 10,000, embedded as `core/internal/lists/popular.txt` | https://tranco-list.eu/list/8PNVV | MIT | In use. A guarded list never blocks these sites or their `www.` names. Users' pages on popular hosts (`someone.weebly.com`) are still blocked |
| Phishing | Phishing Army | — | CC BY-NC 4.0 (no commercial use) | Not used |
| Phishing | malware-filter `phishing-filter` (OpenPhish, PhishTank, IPThreat) | https://malware-filter.gitlab.io/malware-filter/phishing-filter-hosts.txt | The filters are CC BY-SA 4.0 (copyleft) | Not used. Good quality (about 16,000 domains), but the licence is not permissive |
| Phishing, scam, fraud | The Block List Project | — | Unlicense | Not used. Repository archived; many wrong blocks (bitcoin.org, binance.us, ke.com) |
| Chinese scam sites | CN-Malicious-website-list; BH6AOV/hosts_blacklist | — | GPL-3.0; no licence | Not used. Not updated since 2018 and 2020. No usable Chinese scam list was found |
