# Changelog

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
