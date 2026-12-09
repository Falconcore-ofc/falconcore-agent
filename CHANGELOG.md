# Changelog

All notable changes to `falconcore-agent`. Source: https://github.com/Falconcore-ofc/falconcore-agent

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
