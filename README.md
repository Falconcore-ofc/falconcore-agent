# FalconCore Security Agent

[![PyPI](https://img.shields.io/pypi/v/falconcore-agent)](https://pypi.org/project/falconcore-agent/)
[![Python](https://img.shields.io/pypi/pyversions/falconcore-agent)](https://pypi.org/project/falconcore-agent/)
[![Tests](https://github.com/Falconcore-ofc/falconcore-agent/actions/workflows/tests.yml/badge.svg)](https://github.com/Falconcore-ofc/falconcore-agent/actions/workflows/tests.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](https://github.com/Falconcore-ofc/falconcore-agent/blob/main/LICENSE)

A lightweight endpoint security agent for **macOS, Windows and Linux**. It looks for crypto-miners, keyloggers, connections to backdoor/C2 ports and risky downloads. It also enforces file-hash DLP rules, and reports new findings to a [FalconCore](https://falconcore.io) dashboard that you share with your team.

It runs as a system tray app, headless in a terminal, or as a background service that starts at login. No administrator rights are needed.

Built by [Modern Logic Labs](https://modernlogiclabs.com). Source: [github.com/Falconcore-ofc/falconcore-agent](https://github.com/Falconcore-ofc/falconcore-agent)

---

## Quick start

```bash
pip install falconcore-agent            # or: pipx install falconcore-agent

# 1. Sign in at https://falconcore.io and copy the enrollment token
#    shown on Dashboard → Agents (https://falconcore.io/dashboard/agents)
# 2. Enroll this device and run one scan
falconcore-agent --token fce_your_token --once

# 3. Keep it running in the background at login
falconcore-agent service install

# 4. Check that everything is connected
falconcore-agent status
```

Prefer a tray icon? After enrolling, run `falconcore-agent` with no arguments.

The free plan covers up to 10 devices per organization. Invite teammates from **Dashboard → Organization**; everyone in the organization sees the same devices and findings.

## What it detects

The agent scans every 5 minutes by default. It sends a finding to your dashboard the first time it appears, and again only if it's still there 24 hours later.

| Check | What is flagged | Severity |
|---|---|---|
| Crypto-miners | Known miner programs (xmrig, minerd, ethminer, t-rex, lolminer, …) matched by whole name, or any process whose command line uses a mining pool (`stratum+tcp://`, `--donate-level`, …) | High |
| Keyloggers | Known keylogger programs (logkeys, ardamax, refog, …) | High |
| Programs running from temp or Downloads | Executables started from `/tmp`, `/var/tmp`, `/dev/shm`, `%TEMP%` or `~/Downloads` (system and `/Applications` paths are skipped) | Medium |
| Suspicious connections | Established connections to classic backdoor, C2 or mining-pool ports: 4444, 1337, 31337, 6666–6669, 3333, 14444, 14433, 5555. Loopback, link-local and multicast addresses are ignored | Medium–High |
| Risky downloads | Files in Downloads that *this* OS would run: `.exe`, `.ps1`, `.bat`, `.js`, `.msi`, … on Windows; `.jar`, `.command`, `.scpt` on macOS; `.jar`, `.run`, `.AppImage` on Linux | Low |
| **DLP** | Any file in your DLP folders whose SHA-256 matches a rule from your dashboard | Rule's severity |
| **Antivirus (ClamAV)** | Files created or changed in Downloads, Desktop and Documents since the last scan, checked hourly with your installed ClamAV (`clamdscan` if `clamd` is running, else `clamscan`). Detections can be reported or quarantined | Critical |
| **macOS behavior** | Every running program gets a 0–100 risk score from independent signals: unsigned, ad-hoc or broken code signature; downloaded and not notarized; running from temp, Downloads, a hidden folder or a disk image; program file deleted while running; started by Word, Preview, a browser or Mail; reverse-shell, `curl … \| sh` or encoded command lines; fake AppleScript password prompts (the Atomic/AMOS stealer trick); keychain dumping; known macOS malware family names. Reported at 40+ | Medium–Critical |
| **Autostart (EDR)** | LaunchAgents/LaunchDaemons, systemd units, autostart entries, crontabs, Windows Run keys and Startup folders. The first scan records a baseline; new items are reported after that, and any item that runs a program from a temp, Downloads or hidden folder is reported right away | Medium–High |

### Device compliance

`falconcore-agent compliance` checks the device settings that SOC 2 and ISO 27001 audits (and tools like Drata) ask about, and the agent sends them to your dashboard hourly:

| Check | macOS | Windows | Linux |
|---|---|---|---|
| Disk encryption | FileVault | BitLocker on C: | LUKS/dm-crypt root |
| Antivirus | ClamAV with signatures ≤ 7 days old, or CrowdStrike, SentinelOne, Sophos, Defender, Jamf Protect, … | Windows Security Center (Defender or another AV, enabled and up to date) | ClamAV with fresh signatures |
| Auto-updates | Software Update checks and installs security updates | No `NoAutoUpdate` policy | unattended-upgrades or dnf-automatic |
| Screen lock | Screen saver or display sleep, plus password, within 15 minutes | Secure screen saver or display timeout within 15 minutes | GNOME lock within 15 minutes |
| Password manager | 1Password, Bitwarden, Apple Passwords, LastPass, Dashlane, Keeper, KeePassXC, … | same list | same list |
| Firewall | Application firewall | All profiles on | ufw or firewalld |
| Also on macOS | Gatekeeper, System Integrity Protection | | |

A device is **compliant** when disk encryption, antivirus, auto-updates, screen lock and password manager all pass. Checks run read-only commands and never need admin rights; anything that can't be determined is reported as `unknown`, never guessed.

### What it does not do

- It does not ship its own signature engine: antivirus scanning uses the ClamAV you install (`falconcore-agent av install-help`). Without ClamAV, the antivirus scan is skipped and the compliance check reports that.
- It doesn't watch files or processes in real time. Checks run on the scan interval, so a program that starts and exits between scans can be missed. Commercial macOS EDRs get a live event stream from Apple's Endpoint Security framework, which requires a system extension with an Apple-granted entitlement; this agent runs as a normal user process.
- It doesn't scan memory.
- On macOS without root, the network check only covers connections from your own user's processes.

## DLP rules

Add SHA-256 rules on **Dashboard → Settings & DLP**. The agent fetches them every hour and checks every file type in the folders listed in `dlp_paths` (Downloads, Desktop and Documents by default).

| Action | What happens |
|---|---|
| `log` | Reported to the dashboard. The file is left alone. |
| `warn` | Reported, with a local warning. The file is left alone. |
| `quarantine` | The file is moved to `~/FalconCore/Quarantine` (owner-only permissions) and reported. |
| `block` | Same as quarantine. |

`log` and `warn` violations are reported once per file, then again only after the re-alert window (24 hours by default). Reports that fail while you're offline are kept in `~/FalconCore/failed_violation_reports.json` and re-sent automatically. A report that fails 10 times is dropped.

### Quarantine

```bash
falconcore-agent quarantine list                 # what has been quarantined, with ids
falconcore-agent quarantine restore 6ede6e73     # put a file back (id or a 4+ character prefix)
falconcore-agent quarantine restore 6ede6e73 --to ~/Desktop/copy.pdf
```

Restore checks the file's SHA-256 first. A restored file is not quarantined again unless its contents change.

## Commands

```text
falconcore-agent                        run with the system tray icon
falconcore-agent --token TOKEN          enroll this device in your organization
falconcore-agent --console              run in the terminal without a tray icon
falconcore-agent --once                 run one scan, print findings and exit
falconcore-agent --once --json          ...as JSON on stdout (progress goes to stderr)
falconcore-agent --once --fail-on high  exit code 2 if any finding is high or critical (CI, cron)
falconcore-agent --server URL           use a self-hosted FalconCore server
falconcore-agent --config PATH          use another config file
falconcore-agent --version

falconcore-agent status [--offline]     enrollment, server check, service, quarantine, latest version
falconcore-agent compliance [--json]    disk encryption, AV, updates, screen lock, password manager, firewall
falconcore-agent compliance --send      ...and send it to your dashboard now (exit code 3 if not compliant)
falconcore-agent av status              ClamAV version and signature age
falconcore-agent av scan [PATH...]      scan paths, or files changed since the last scan (--full: everything)
falconcore-agent av install-help        how to install ClamAV
falconcore-agent service install        start in the background at login
falconcore-agent service uninstall
falconcore-agent service status
falconcore-agent quarantine list | restore ID [--to PATH]
falconcore-agent unenroll               forget this device's credentials
```

`falconcore` is a shorter alias for `falconcore-agent`.

### Background service

`falconcore-agent service install` runs the agent headless (`--console`) as your user:

- **macOS:** a LaunchAgent at `~/Library/LaunchAgents/io.falconcore.agent.plist`. Logs go to `~/Library/Logs/FalconCore/agent.log`. It restarts if it crashes.
- **Linux:** a systemd user unit at `~/.config/systemd/user/falconcore-agent.service`. Read logs with `journalctl --user -u falconcore-agent`. To keep it running while you're logged out, run `loginctl enable-linger $USER`.
- **Windows:** the command prints a `schtasks` line. Run it in a Command Prompt to start the agent at login. The agent doesn't create the scheduled task itself.

Enroll first (`--token`), because the service uses the credentials saved in your config.

## Configuration

The config file is created on first run:

- **macOS / Linux:** `~/.config/falconcore/agent.json` (mode 600)
- **Windows:** `%APPDATA%\FalconCore\agent.json`

```json
{
  "server_url": "https://falconcore.io",
  "scan_interval": 300,
  "dlp_paths": ["~/Downloads", "~/Desktop", "~/Documents"],
  "dlp_max_file_mb": 200,
  "dlp_max_files": 20000,
  "realert_hours": 24,

  "av_enabled": true,
  "av_action": "report",
  "av_interval_minutes": 60,
  "av_paths": ["~/Downloads", "~/Desktop", "~/Documents"],
  "edr_enabled": true,
  "behavior_enabled": true,
  "posture_interval_minutes": 60,

  "ignore_rules": ["file.risky_download"],
  "ignore_processes": ["my-test-miner"],
  "ignore_paths": ["~/Projects/malware-lab"],
  "ignore_remote": ["10.0.0.5:4444", ":6667"]
}
```

| Key | Meaning |
|---|---|
| `scan_interval` | Seconds between scans (default 300). |
| `dlp_paths` | Folders checked against DLP rules. Hidden folders, `node_modules`, `.git`, virtualenvs and caches are skipped. |
| `dlp_max_file_mb`, `dlp_max_files` | Files larger than this are skipped, and a scan stops after this many files. |
| `realert_hours` | How long before a finding that is still present is reported again. |
| `av_enabled`, `av_action` | ClamAV scanning on or off; `report` (default) or `quarantine` detections. |
| `av_interval_minutes`, `av_paths`, `av_max_files`, `av_max_file_mb` | How often and what ClamAV scans (default hourly, up to 5,000 changed files of up to 100 MB). |
| `edr_enabled`, `behavior_enabled` | Autostart monitoring and the macOS behavior engine. |
| `posture_interval_minutes` | How often compliance posture is sent (default 60). |
| `ignore_rules` | Rule ids to silence: `process.miner_name`, `process.miner_cmdline`, `process.keylogger_name`, `process.runs_from_temp`, `network.suspicious_port`, `file.risky_download`, `dlp.file_hash`, `av.malware`, `macos.behavior`, `edr.persistence_new`, `edr.persistence_suspicious`. |
| `ignore_processes` | Process names to silence (case-insensitive). |
| `ignore_paths` | Files or folders to silence, for both file findings and programs running from them. |
| `ignore_remote` | Network findings to silence: `ip`, `ip:port` or `:port`. |

The agent writes `agent_id` and `api_key` to this file when it enrolls. File hashes are cached in `agent-state.json` in the same folder, keyed by size and modification time, so unchanged files aren't read again.

## Privacy: what is sent to the server

The agent only talks to your FalconCore server (`https://falconcore.io` unless you pass `--server`) over HTTPS. It authenticates with a per-device API key.

| When | Data sent |
|---|---|
| Enrollment | Hostname, MAC address, OS name and version, agent version, enrollment token |
| After every scan | Status text, number of active findings, time of the last scan |
| New findings | Rule, severity and a one-line message, plus details: process name, path and PID; remote IP and port; file path, SHA-256 and size |
| DLP violations | Rule, file path and name, SHA-256, action taken, local username |
| Hourly | A request for your organization's DLP rules |

The agent **never uploads file contents**. Its only other outbound requests are:

- An hourly version check to `pypi.org`. Updates are installed only when you choose **Install update** in the tray, which pins the exact new version with pip.
- If you opt in with `FALCONCORE_TRACING=1`, OpenTelemetry traces sent to *your own* collector, not to FalconCore (see below).

## Python API

```python
from falconcore_agent import FalconCoreAgent

agent = FalconCoreAgent(enroll_token="fce_your_token")   # server defaults to https://falconcore.io

if agent.register_agent():
    agent.fetch_dlp_config()
    for finding in agent.run_security_scan():
        print(finding.severity, finding.title)
```

## Optional tracing

```bash
pip install "falconcore-agent[tracing]"
FALCONCORE_TRACING=1 OTEL_EXPORTER_OTLP_ENDPOINT=http://localhost:4318 falconcore-agent --console
```

Traces are sent over OTLP/HTTP, which Jaeger (1.35 and later), Grafana Tempo and the OpenTelemetry Collector accept. The standard `OTEL_EXPORTER_OTLP_*` environment variables apply.

## Requirements

- Python 3.9 to 3.14.
- macOS, Windows or Linux.
- The tray app uses `rumps` on macOS and `pystray` with Pillow elsewhere; both install automatically. On Linux the tray needs a desktop with a system tray. Without one, use `--console` or `service install`.
- Outbound HTTPS to your FalconCore server.

## Development

```bash
git clone https://github.com/Falconcore-ofc/falconcore-agent
cd falconcore-agent
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
pytest
python -m build
```

The detection rules in `src/falconcore_agent/detection.py` are pure functions, so you can test them without psutil or a network. Bug reports and pull requests are welcome at [GitHub Issues](https://github.com/Falconcore-ofc/falconcore-agent/issues).

## Upgrading from 2.1.x

2.1.x agents can't send a token. Either upgrade (`pip install --upgrade falconcore-agent`) and enroll with `--token`, or set their server URL to `https://falconcore.io/e/<your-token>`.

## License

MIT. See [LICENSE](https://github.com/Falconcore-ofc/falconcore-agent/blob/main/LICENSE).
