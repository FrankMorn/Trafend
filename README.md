<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="app/brand/logo-on-dark.svg">
    <img src="app/brand/logo-on-light.svg" width="88" alt="Trafend">
  </picture>
</p>

<h1 align="center">Trafend</h1>

<p align="center">
  See it, and stay in control: where every program on your computer connects.<br>
  An app firewall for everyday people, on macOS and Windows.
</p>

<p align="center">
  <b>English</b> · <a href="README.ja.md">日本語</a> · <a href="README.zh-Hans.md">简体中文</a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/macOS-15%2B-000000?logo=apple&logoColor=white" alt="macOS 15+">
  <img src="https://img.shields.io/badge/Windows-10%20%2F%2011%20preview-0078D4?logo=windows&logoColor=white" alt="Windows 10/11 preview">
  <img src="https://img.shields.io/badge/status-preview-orange" alt="Preview">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0-blue" alt="GPL-3.0"></a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/media/en/flow-dark.gif">
    <img src="docs/media/en/flow-light.gif" width="780" alt="Data flow: where apps connect, through Trafend">
  </picture>
</p>

The interface speaks English, Japanese and Simplified Chinese, following your system's language (you can change it in Settings).

## Why Trafend

Look at Japan in 2026.

In June, a zero-day in the email platform KDDI hosts for six providers, BIGLOBE, NIFTY and J:COM among them, leaked 12.23 million email addresses and 7.61 million passwords[^kddi]. The same month, someone walked off with the records of 4.38 million Aflac Japan customers and agents, bank account details of 230,000 people included[^aflac]. In September, the names, addresses and birthdays behind 6.6 million Times Car accounts were stolen, and the identity documents of 1.6 million of them were accessed[^times]. That month, ransomware hit the Keio Group: the data of up to about 10.63 million people may have leaked, including copies of some 1.6 million passports of foreign guests at the Keio Plaza Hotel[^keio]. In October, Daiichikosho (BIG ECHO) said 8.72 million member records may have leaked, all because one computer of one employee at a contractor caught malware[^dk]. In November, Nitori announced that up to 37.62 million customer records may have gone out[^nitori].

The Personal Information Protection Commission puts it more bluntly: from April to mid-October, 2,094 leaks caused by unauthorized access were reported, already 1.7 times the whole previous year, about 260 million person-records in all[^ppc]. Japan has 120 million people. Your name, phone number, email and address are most likely in some archive on a hacker forum already, and in more than one.

You can't stop those leaks. But what they turn into next is about you: a "delivery notice" with your real name and the thing you just bought, an installer that looks genuine, a link asking you to "update your verification method". Once you click, it happens on your own computer. Daiichikosho's 8.72 million records started on one employee's computer.

**The first thing a program that steals does is go online.** The most common kind today is the infostealer: no ransom, no damage, it quietly packs up the passwords, sessions and chats your browser keeps and sends them off in seconds. It can fool your eyes, but not this: what it takes has to be sent out.

**AI agents bring it one step closer.** In August 2025, a poisoned release of the Nx developer tools called Claude Code and Gemini CLI on developers' machines as it installed, with the flags that skip every confirmation, and had them go through `.env` files, keys and wallets; more than 2,000 secrets ended up online[^nx]. In February this year it got stranger: someone hid an instruction in the title of a GitHub issue, the AI bot the Cline project used to sort issues did as told, and the attacker went on to get the release credentials and publish a tampered Cline under the official name, which stayed on npm for about 8 hours[^cline]. The more you let an AI do, the more it can take when someone else is giving the orders.

Can you see any of this? The moment you turn on your computer, dozens of programs go online: the browser, chat apps, office suites, and a crowd of background helpers and AI tools you have never heard of. Almost all of them are doing honest work, but you can't see them, so you can't tell which one isn't. Old-school firewalls can control them, but they speak in ports, protocols and IP addresses; ordinary people can't read that, and end up clicking "Allow" all the way.

What Trafend does is simple: **it puts every connection your computer makes into plain words, right in front of you, and lets you decide.** An unfamiliar program reaching out for the first time asks you first; a tool that sent a few hundred MB to a strange address at night gets pointed out; where your AI agent sent your code is there for you to see.

It can't stop a big company's servers from being breached, and it is not antivirus. It guards the last door: the moment your own computer sends something out.

[^kddi]: [The Japan Times, 2026-07-07](https://www.japantimes.co.jp/business/2026/07/07/companies/kddi-passwords-number/), [SecurityWeek](https://www.securityweek.com/12-million-impacted-by-data-breach-at-japanese-telco-kddi/)
[^aflac]: [SecurityWeek](https://www.securityweek.com/aflac-japan-data-breach-impacts-4-38-million/), [Aflac Form 8-K, 2026-06-30](https://www.sec.gov/Archives/edgar/data/0000004977/000162828026046124/afl-20260630.htm)
[^times]: [BleepingComputer](https://www.bleepingcomputer.com/news/security/times-car-confirms-data-breach-affecting-66-million-user-accounts/)
[^keio]: [TechnoEdge, 2026-11-24](https://www.techno-edge.net/article/2026/11/24/5804.html), [@IT](https://atmarkit.itmedia.co.jp/ait/articles/2611/26/news035.html)
[^dk]: [ビジネス+IT](https://www.sbbit.jp/article/cont1/187367)
[^nitori]: [@IT, 2026-11-10](https://atmarkit.itmedia.co.jp/ait/articles/2611/10/news032.html), [INTERNET Watch](https://internet.watch.impress.co.jp/docs/news/2154931.html)
[^ppc]: [nippon.com (Jiji Press)](https://www.nippon.com/ja/articles/-/56646), [サイバーセキュリティ.com](https://cybersecurity-jp.com/news/117908)
[^nx]: [Socket](https://socket.dev/blog/nx-packages-compromised), [BleepingComputer](https://www.bleepingcomputer.com/news/security/ai-powered-malware-hit-2-180-github-accounts-in-s1ngularity-attack/)
[^cline]: [Cloud Security Alliance](https://labs.cloudsecurityalliance.org/research/csa-research-note-clinejection-prompt-injection-cicd-cache-p/), [Snyk](https://dev.to/snyk/how-clinejection-turned-an-ai-bot-into-a-supply-chain-attack-4hke)

## Principles

- **Plain words.** "Spotify wants to connect to api.spotify.com", not "outbound TCP 443 → 35.186.224.25". Every block says why: which list, which rule.
- **You decide, without being nagged.** A new program asks before it goes online for the first time; for the first 15 minutes after you install Trafend, it learns and stays quiet; no pop-ups while you are in full screen, presenting, in a Focus mode, or away from the computer: it asks when you're back.
- **See first, then control.** The data flow, each app's traffic and the sites it visits most, the trend hour by hour: all on the home page. Control starts with understanding.
- **Honest.** Trafend checks itself to see that protection really works; the security checkup gives leads and evidence, never draws conclusions for you and never touches your software; what it can't do, it says it can't.
- **Your data stays on your computer.** No account, nothing of yours collected. Trafend itself goes online for three things only: downloading blocklists, updating its recognition rules, and sending your DNS queries, encrypted, to the provider you chose.

## What it does

**A new program going online asks you first.** A small window tells you who it is, where it wants to connect, which folder the program is in and what started it. Until you answer, its connections are held back.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/media/en/prompt-dark.png">
  <img src="docs/media/en/prompt-light.png" width="340" alt="The prompt window">
</picture>

**Agents.** See which project an AI coding tool is working in and where it sends your code and conversations; block its own usage reports with one click; when a command it started connects somewhere it shouldn't, Trafend asks you to take a look.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/media/en/agents-dark.png">
  <img src="docs/media/en/agents-light.png" width="780" alt="Agents">
</picture>

**Security checkup.** Alerts you right away when someone scans your computer's ports or keeps trying to log in; finds what on your computer may be watching you: endpoint management software, certificates that decrypt your HTTPS, remote control tools, and programs behaving suspiciously, like sending data to the same address every 5 minutes on the dot, or quietly uploading hundreds of MB in the middle of the night. Each finding comes with evidence; you judge.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/media/en/privacy-dark.png">
  <img src="docs/media/en/privacy-light.png" width="780" alt="Security checkup: how apps go online">
</picture>

**And also:**

- Encrypted DNS (Cloudflare, Quad9, AdGuard, AliDNS, Tencent DNSPod); when it can't be reached, it falls back to the network's own DNS and blocking goes on
- Three blocklists, ads and trackers, malicious sites, adult content: one switch each
- An "allowed to go online" switch per app, or block only some of its sites
- An activity log in plain words, with filters; every entry shows who, when and why
- Recognizes the login pages of hotel and airport Wi‑Fi; pause with one click; on Windows, a game mode that steps aside for games with anti-cheat
- Lives in the menu bar, starts at login, system notifications

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/media/en/home-dark.png">
  <img src="docs/media/en/home-light.png" width="780" alt="Overview">
</picture>

## Install

**macOS 15 or later:** download the `.dmg` from [Releases](../../releases/latest), drag Trafend into Applications and open it. The app is notarized by Apple. When there is a new version, Trafend tells you; click "Update and restart".

The first time you turn protection on, macOS asks you twice: first to allow Trafend's system extension in System Settings, then to let it filter network content. Trafend shows you where to click, step by step.

**Windows 10 / 11 (preview):** download `trafend-setup-….exe` from [Releases](../../releases/latest) and run it; no administrator rights needed. The installer is not code-signed yet, so SmartScreen says "Windows protected your PC": click "More info" → "Run anyway". To really block, Trafend asks once for administrator rights to install its background service. The Windows version is still being tested on real machines; if something goes wrong, please open an [issue](../../issues).

## Roadmap

**Works today**

- [x] macOS: system extension (content filter + DNS proxy), signed with Developer ID and notarized
- [x] Asking about new apps, a switch per app, blocking per site, learning mode
- [x] Encrypted DNS, three blocklists, captive portal detection, self-check
- [x] Data flow, traffic stats, an activity log in plain words
- [x] Agents: recognizes AI coding tools and the commands they start, project by project
- [x] Security checkup: probes from outside (port scans, repeated login attempts), monitoring software, HTTPS decryption, remote control, suspicious network behavior
- [x] In-app updates: signed update packages, the system extension updated along with the app
- [x] English and Japanese interface

**Next**

- [x] The first public release: v0.1.0
- [ ] Windows ready for everyone: real-machine testing of the background service and blocking, code signing (the installer is there)
- [ ] Lighter on memory: release the main window when only the menu bar icon is left (about 110 MB → 85 MB); a more compact store for blocklists

**Later**

- [ ] Managing incoming connections
- [ ] Editing rules as text, for those who want to write their own
- [ ] Syncing settings between devices
- [ ] A team edition: one network policy for agents and apps, sent to a group of computers

Ideas and problems are welcome as [issues](../../issues).

## Development

The core, written in Go (`core/`), does DNS, the blocklists, the decisions and the log; the interface (`app/`) is built with [MyGo](https://github.com/egoist/mygo) and lobe-mygo; the macOS system extension is in `macos/`. Without real filtering, the core can run on simulated traffic, so you can develop on any system:

```sh
cd app && go run .
```

Running, testing, building and the code layout are in [docs/dev.md](docs/dev.md), the macOS build in [macos/README.md](macos/README.md), the design in [docs/design/](docs/design/00-trafend-design.md). Translations live in `core/pkg/l10n/catalog/` and `app/l10n/`, keyed by the Chinese source text.

## License

[GPL-3.0](LICENSE). You are free to use, study, change and share Trafend; if you share a changed version, publish its source under GPL-3.0 too.

Licenses of third-party components and data are in [docs/licenses/](docs/licenses/), [app/brand/](app/brand/) and [app/devlogos/](app/devlogos/). The name "Trafend" and its icon are not licensed with the code: please give a fork another name.
