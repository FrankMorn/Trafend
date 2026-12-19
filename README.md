<p align="center">
  <b>English</b> · <a href="README.ja.md">日本語</a> · <a href="README.zh-Hans.md">简体中文</a>
</p>

<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/media/trafend-dark.svg">
    <img src="docs/media/trafend-light.svg" width="252" alt="Trafend">
  </picture>
</h1>

<p align="center">
  <strong>See where your apps connect. Choose what gets through.</strong><br>
  An open-source app firewall for macOS and Windows. No account required.
</p>

<p align="center">
  <b><a href="https://github.com/FrankMorn/Trafend/releases/latest">Download</a></b> &nbsp;·&nbsp; <a href="#installation">Installation</a> &nbsp;·&nbsp; <a href="#features">Features</a> &nbsp;·&nbsp; <a href="#development">Development</a> &nbsp;·&nbsp; <a href="docs/why.md">Why Trafend</a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/media/en/home-dark.png">
    <img src="docs/media/en/home-light.png" width="880" alt="Traffic overview">
  </picture><br>
  <sub>Sample traffic shown throughout.</sub>
</p>

## Installation

Choose the installer for your system on the [releases page](https://github.com/FrankMorn/Trafend/releases/latest).

| Platform | Installer | Enable protection |
| --- | --- | --- |
| **macOS 15+** | Apple-notarized `.dmg` | Drag Trafend to Applications and open it. In System Settings, allow the system extension, then approve network content filtering. |
| **Windows 10 / 11** (preview) | `trafend-setup-….exe` | Install as a regular user. Enabling filtering requires administrator approval to install the background service. |

> [!NOTE]
> The Windows installer is unsigned and may trigger a SmartScreen warning.

The interface follows your system language. Switch between English, Japanese and Simplified Chinese in Settings.

## Features

### See where traffic goes

Follow each app on the left to its destinations on the right. Thicker lines mean faster transfers.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/media/en/flow-dark.gif">
    <img src="docs/media/en/flow-light.gif" width="780" alt="Live connections from apps to their destinations">
  </picture>
</p>

### Decide when an app first connects

Trafend shows the app, its destination and the reason behind its recommendation. Allow or deny just this request, or save your choice for next time.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/media/en/prompt-dark.png">
    <img src="docs/media/en/prompt-light.png" width="420" alt="Docker asking to connect to production.cloudflare.docker.com">
  </picture>
</p>

### Apps

Sort by traffic to see how much data each app uses and how often it was blocked. Turn off the switch beside an app to deny it network access.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/media/en/apps-dark.png">
    <img src="docs/media/en/apps-light.png" width="880" alt="Trafend · Apps">
  </picture>
</p>

### Network activity

Expand the summary to see which sites were blocked most often. Select an app or site to filter the log and check when a connection was blocked and why.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/media/en/activity-dark.png">
    <img src="docs/media/en/activity-light.png" width="880" alt="Trafend · Network activity">
  </picture>
</p>

### Trace AI tools back to a project

See which destinations a coding agent contacts and which commands it starts. You can block known telemetry endpoints and review unexpected connections from those commands.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/media/en/agents-dark.png">
    <img src="docs/media/en/agents-light.png" width="880" alt="Coding agents and their network activity by project">
  </picture>
</p>

### Security checkup

Trafend runs a daily check and puts urgent findings first. You can run another check or export a report at any time.

- **Network** · Review the gateway, DNS settings, nearby devices and open ports. Look for port scans and repeated login attempts.
- **Device privacy** · Check for monitoring tools, remote access and signs of HTTPS interception. See which apps used the camera or microphone in the past seven days.
- **App behavior** · Review telemetry destinations, periodic connections and upload spikes. Expand a finding to inspect the evidence before restricting an app.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/media/en/checkup-dark.png">
    <img src="docs/media/en/checkup-light.png" width="880" alt="Trafend · Security checkup">
  </picture>
</p>

<details>
<summary><strong>Example of a process sending data every five minutes</strong></summary>

A helper process contacts the same server every five minutes. Is it checking for updates? Review the timestamps, upload volume and executable path before deciding whether to restrict it.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/media/en/privacy-dark.png">
    <img src="docs/media/en/privacy-light.png" width="780" alt="Evidence for a recurring connection">
  </picture>
</p>

</details>

### Filtering and privacy

- **App rules** · Block an entire app or just selected sites. Learning mode reduces prompts while you get started.
- **Blocklists** · Toggle ads and trackers, malicious sites and adult content independently.
- **Encrypted DNS** · Choose a resolver. If it becomes unreachable, Trafend falls back to the network’s DNS and keeps filtering.
- **Local history** · Connection history stays on your device. Trafend checks for updates and downloads blocklists and recognition rules.

## Roadmap

- **Next** · Test Windows filtering on more machines, sign the installer and reduce memory use.
- **Longer term** · Inbound rules, a text editor for rules, settings sync and shared policies for teams.

[Changelog](CHANGELOG.md) · [Report a problem or suggest a feature](https://github.com/FrankMorn/Trafend/issues)

## Development

From the repository root, run the app with Go. If no core is running, the app starts an embedded core. Trigger simulated connections from Settings.

```sh
cd app && go run .
```

[Go core](core/) · [MyGo UI](app/) · [macOS system extension](macos/) · [Core translations](core/pkg/l10n/catalog/) · [UI translations](app/l10n/)

[Build and test](docs/dev.md) · [macOS packaging](macos/README.md) · [Design notes](docs/design/00-trafend-design.md)

## License

[GPL-3.0](LICENSE). You are free to use, study, change and share Trafend. If you share a changed version, publish its source under GPL-3.0 too.

Licenses of third-party components and data are in [docs/licenses/](docs/licenses/), [app/brand/](app/brand/) and [app/devlogos/](app/devlogos/). The name "Trafend" and its icon are not licensed with the code. Please give a fork another name.
