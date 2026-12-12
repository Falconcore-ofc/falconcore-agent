# Changelog

All notable changes to `falconcore-agent`. Source: https://github.com/Falconcore-ofc/falconcore-agent

## 2.6.0

Endpoint protection: the agent now does real-time-ish antivirus, host intrusion detection (the OSSEC feature set), C2 callback detection, DNS/IP sinkholing from the console, behavior and ransomware detection, and file reputation with a local ML model. Every engine sends a scan record, so the falconcore.io device page shows what ran, when, how long it took and what it found.

**New**
- **ClamAV, on write and scheduled.** New or changed files in the watched folders are scanned about a minute after they're written (every 5 minutes without `clamd`). There is also an hourly incremental scan and a weekly full scan of your home folder. The agent keeps its own signature database up to date with `freshclam` every 6 hours (`av_update_hours`), so it no longer depends on the system copy being fresh. `falconcore-agent av scan PATH --send` reports a manual scan to the dashboard.
- **Behavior engine on Linux and Windows** (macOS already had one). It scores reverse shells, download-and-run, encoded PowerShell, LOLBin downloads (certutil, bitsadmin, mshta, …), shadow-copy deletion, log clearing, credential dumping, Defender tampering, deleted or memfd executables and shells spawned by Office or a PDF reader. Findings start at a score of 40.
- **Ransomware detection.** A burst of rewrites with encrypted-looking contents, mass renames to ransomware extensions or a ransom note raises a critical finding naming the processes writing the most. `ransomware_action: "suspend"` also pauses them.
- **File reputation.** New executables, scripts, Office files with macros, disk images and shortcuts get static checks (double extension, packed, dropper script, …). Their SHA-256 is then looked up in CIRCL hashlookup (on by default), MalwareBazaar (`abusech_auth_key`) and VirusTotal (`virustotal_api_key`, rate-limited to the free tier). **Only hashes are sent. Files are never uploaded.**
- **ML file scoring.** A gradient-boosted model trained by Modern Logic Labs on the public EMBER2024 dataset (2.1 million files) scores Windows executables (including .NET), ELF binaries and PDFs locally, with no network and in pure Python. On EMBER2024's held-out test set (756,000 files) its AUC is 0.992 and it catches 88% of malware at a 1% false-positive rate. It adds to the reputation score; it never quarantines on its own. See NOTICE.
- **C2 callback detection.** The agent downloads Feodo Tracker, Emerging Threats and Spamhaus DROP daily and checks every connection against them on every scan. Once a day it also sweeps the network tables: sockets in all states, ARP/neighbour cache, routes, the hosts file and the Windows DNS cache. Matches are reported with the process, PID and feed.
- **Sinkhole and DNS control from the console.** Domains and IPs you sinkhole on falconcore.io (for one device or all of them) are applied within 5 minutes. Domains are pointed at 0.0.0.0 in a managed hosts-file block. IPs are dropped by nftables/iptables, a pf anchor on macOS or Windows Firewall. Each device reports back whether every rule is applied. Changing these needs administrator rights; a normal-user agent reports `needs_privilege`, and `sudo falconcore-agent sinkhole apply` applies them. Loopback, link-local, very wide ranges and falconcore.io itself are always refused.
- **File integrity monitoring.** SHA-256, size, mode and owner of system configuration (`/etc`, SSH and sudo config, systemd, LaunchDaemons, hosts, cron, …) and your shell profiles, checked hourly against a baseline. Large batches (software updates) are collapsed into one finding.
- **Log analysis.** SSH brute force (10+ failures from one address), new SSH logins, sudo/su failures and refusals, new accounts and users added to admin groups. Sources are `auth.log`/`secure`/journald on Linux, the unified log on macOS and the Security event log on Windows. Optional active response (`active_response.enabled`) blocks brute-forcing addresses for an hour.
- **Rootkit checks** every 12 hours: known rootkit files, `ld.so.preload`, extra UID 0 accounts, hidden processes, promiscuous interfaces, files hidden in `/dev`, SUID files in temp folders, world-writable files in `/etc`, hosts-file redirects of security sites, and `DYLD_INSERT_LIBRARIES`.
- `falconcore-agent run fim|rootcheck|logs|intel|sweep|behavior|onwrite|status [--send] [--json]` runs one engine now. `falconcore-agent file PATH... [--offline]` gives the ClamAV, reputation and ML verdict for files. `falconcore-agent sinkhole status|apply|clear` shows and applies console rules.
- The compliance posture now includes each engine's status, which the dashboard shows as Protection tiles.
- **Compliance modules.** Turn on PCI DSS, SOC 2 or ISO 27001 for your organization on falconcore.io, and every device switches on the engines that framework needs, checking for changes every 15 minutes. Modules only tighten a device's settings: they switch engines on and shorten intervals, never the reverse. Set `console_managed: false` in a device's config to keep its local settings.
- **Shared reputation server.** `falconcore-agent reputation-server` looks hashes up in MalwareBazaar, CIRCL and (with a key) VirusTotal for a whole fleet and caches the answers in SQLite: malware and known-good for 30 days, not found for 24 hours. Agents with `reputation_server` set ask only that server, authenticating with their falconcore.io agent key (rate-limited per agent), so API keys live on one machine and each file uses the quota once. If the server can't be reached, the agent skips the reputation step and still gives its ClamAV and ML verdict.
- **Firewall module.** Turns the host firewall on and enforces the allow/deny rules you set in the console for all devices or for one. It uses the macOS application firewall plus a pf anchor, nftables (or iptables) on Linux, and Windows Defender Firewall. The agent manages only its own rule set. With inbound set to deny, established connections, loopback and the device's SSH port stay open. Rules that would block HTTPS to every address are refused, so a device can't be cut off from the console. Needs administrator rights, like the sinkhole. `falconcore-agent firewall status|apply`.

**Fixed**
- The agent reported version 2.5.0 to the dashboard (a second, stale version string in `main.py`).
- On Linux, the network scan failed with `too many values to unpack (expected 3)`, because psutil's connection tuples were treated as (connection, pid, name) triples.

## 2.5.0

**New**
- **Antivirus with ClamAV.** Every hour the agent scans files created or changed in Downloads, Desktop and Documents with your installed ClamAV and reports detections as critical findings (`av_action: "quarantine"` moves them to quarantine instead). `falconcore-agent av status | scan | install-help`.
- **macOS behavior engine.** Each running program gets a 0–100 risk score from code signing (unsigned, ad-hoc, broken), Gatekeeper provenance (downloaded, not notarized), location (temp, Downloads, hidden, disk image), a deleted program file, process lineage (Office/browser/Mail spawning shells or script hosts), command lines (reverse shells, `curl | sh`, encoded payloads, fake AppleScript password prompts, keychain dumping) and known macOS malware family names. Findings start at 40. Signature checks are cached per binary, so repeat scans take under a second.
- **EDR autostart monitoring** on macOS, Linux and Windows: new LaunchAgents/Daemons, systemd units, autostart entries, crontabs, Run keys and Startup items are reported after a baseline, and any autostart program in a temp, Downloads or hidden folder is reported immediately.
- **Device compliance posture**: disk encryption, antivirus, auto-updates, screen lock (≤ 15 min), password manager and firewall on all three OSes, plus Gatekeeper and SIP on macOS. `falconcore-agent compliance [--json] [--send]`. The agent sends posture to the dashboard hourly (`POST /api/agent/posture`), where it feeds the organization's compliance view and the Drata device sync.

**Fixed**
- Upgrading from 2.1.x copied the old `falconcore-agent.json` as-is, including its server address and API key, so the agent kept talking to retired development servers (for example `*.replit.dev` or `localhost`). Migration now keeps your settings but drops credentials and any server other than falconcore.io; enroll again with `--token`.

## 2.4.0

**New**
- `falconcore-agent service install | uninstall | status` starts the agent in the background at login, with no admin rights: a LaunchAgent on macOS, a systemd user unit on Linux, and a printed `schtasks` command on Windows.
- `falconcore-agent status [--offline]` shows the version, config path, enrollment, scan settings, exclusions, quarantine, pending reports and service state. It also checks that the server accepts this device's key, and looks up the latest version on PyPI. The API key is never printed.
- `falconcore-agent unenroll` removes this device's credentials from the local config.
- `--once --fail-on SEVERITY` exits with code 2 when any finding is at or above that severity (for CI and cron).
- Exclusions in the config silence known-good findings: `ignore_rules`, `ignore_processes`, `ignore_paths` and `ignore_remote`. The scan summary says how many findings were excluded.

**Fixed**
- On Linux machines without a display (servers, containers, SSH sessions), the agent crashed at startup, even with `--console`, because the tray library raised an X11 error while importing. It now falls back to console mode.
- On Windows, the agent crashed with `UnicodeEncodeError` when its output was redirected to a file or pipe (scheduled tasks, logging). Characters the console can't display are now replaced.
- DLP `log` and `warn` rules sent a violation report on every scan (every 5 minutes) for as long as the file existed. They are now reported once per file and re-alerted after `realert_hours`.
- DLP reports that failed while offline were saved to `failed_violation_reports.json` but never re-sent. They are now retried after each scan, and a report is dropped after 10 failed attempts.
- The legacy `alert` DLP action is treated as `warn`. Before, it failed as an unknown action.
- The `[tracing]` extra didn't work: the deprecated Jaeger exporter failed to import (missing `deprecated` module), so tracing silently stayed off. Tracing now uses OTLP/HTTP (`OTEL_EXPORTER_OTLP_ENDPOINT`), which Jaeger, Tempo and the OpenTelemetry Collector accept. Setting `FALCONCORE_TRACING=1` without the extra installed now prints a message instead of doing nothing.
- "Install update" now installs exactly the version it announced (`falconcore-agent==X.Y.Z`).
- The startup banner no longer says "Auto-update system enabled". The agent only checks PyPI and notifies you.

**Changed**
- Requires Python 3.9 or later. On macOS, Python 3.8 could not install the tray dependency (pyobjc no longer supports it). Tested on Python 3.9 to 3.14.
- Package metadata: accurate summary, source, issue tracker and changelog links, SPDX license, and Python 3.13 and 3.14 classifiers.
- The source code is public on GitHub, with tests running in GitHub Actions.

## 2.3.0
**Detection rewritten** (new `falconcore_agent.detection` module, unit-tested):
- No more keyword matching on process names: "crypto"/"miner" substrings flagged system processes (e.g. macOS `CSExattrCryptoService`). Now matches known miner/keylogger binaries as whole words, mining-pool command lines (`stratum+tcp://`), and programs running from temp/Downloads folders.
- The allowlist no longer hides threats: anything containing "python", "node", "test" or "dev" used to be cleared.
- Network: dropped port 8080 (ordinary web traffic); ignores loopback; reports the real remote port (was always 0). Works on macOS without root by checking the user's own processes.
- Risky downloads are OS-aware (a Windows `.exe` on a Mac isn't flagged) and low severity.
- Findings carry a severity and matching threat score.

**DLP**
- Rules now match any file type in `dlp_paths` (default Downloads, Desktop, Documents). 2.2 only hashed `.exe`/`.js`-style files in Downloads, so most rules never fired.
- Hash comparison is case-insensitive.
- `block` records the quarantine path (was a sentence).
- File hashes are cached by size + mtime in `agent-state.json`; large files (`dlp_max_file_mb`), hidden folders and `node_modules`/`.git` are skipped.

**Less noise**
- Each finding is sent once, then re-sent only if still present after `realert_hours` (default 24). 2.2 re-sent every finding every 5 minutes.
- No zero-score "scan summary" event per scan.

**New**
- `falconcore-agent quarantine list` / `restore <id> [--to PATH]` (verifies the SHA-256 before restoring; restored files are not re-quarantined).
- `falconcore-agent --once [--json]` runs one scan and exits (CI, cron, troubleshooting).
- Scan results retry: findings that fail to upload are sent on the next scan; 401 triggers re-registration.
- One failing scanner no longer aborts the whole scan.
- Restart after update works for the `falconcore-agent` command and on Windows.
- Test suite (`pytest`).
- README describes what the agent actually does (removed compliance/ML/dark-web claims).

## 2.2.0
- `falconcore-agent` / `falconcore` commands are installed again (entry points were commented out in 2.1.x)
- New `--token` flag enrolls the device to a falconcore.io account; also `--server`, `--console`, `--config`, `--version`
- Server URL from the command line now actually applies (2.1.x started the tray before setting it)
- Default server is https://falconcore.io
- Registration is reused across restarts instead of creating a new agent every launch; re-registers on 401
- Config moved to `~/.config/falconcore/agent.json` (`%APPDATA%\FalconCore\agent.json` on Windows), mode 600; old `./falconcore-agent.json` is migrated
- `--console` runs headless when stdin isn't a terminal (launchd/systemd)
- DLP config request sends the agent key so rules are per account
- Tracing is optional (`[tracing]` extra, `FALCONCORE_TRACING=1`); fixes a crash when OpenTelemetry is installed but Jaeger isn't reachable
- System tray dependencies install automatically per OS
- Package metadata points at falconcore.io instead of template placeholders
