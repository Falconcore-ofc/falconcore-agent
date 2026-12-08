# Changelog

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
