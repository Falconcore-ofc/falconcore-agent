# 🦅 FalconCore Security Agent

Lightweight endpoint security agent for macOS, Windows and Linux. It watches for crypto-miners, keyloggers, backdoor connections and risky downloads, enforces file-hash DLP rules, and reports to a free [FalconCore](https://falconcore.io) dashboard.

## 🛡️ Features

- **Threat detection**: known miners and keyloggers, mining-pool command lines, programs running from temp folders, connections to backdoor/C2 ports
- **DLP**: SHA-256 rules from your dashboard, applied to any file type in the folders you choose, with log / warn / quarantine / block actions
- **Quarantine with restore**: `falconcore-agent quarantine list | restore <id>`
- **Low noise**: each finding is reported once (re-alerted after 24 h), hashes are cached
- **System tray app** on macOS, Windows and Linux, or headless with `--console`
- **One-shot scans**: `falconcore-agent --once --json`
- **Update notifications** from PyPI; optional OpenTelemetry tracing

## 🚀 Quick Installation

```bash
pip install falconcore-agent

# link the device to your free dashboard (token from https://falconcore.io/dashboard/agents)
falconcore-agent --token fce_your_token
```

Run without the system tray (servers, services): add `--console`.
Agents 2.1.x can't send a token; set their server URL to `https://falconcore.io/e/<your-token>` instead.

## 📊 What It Does

Every 5 minutes (configurable) the agent scans the device and sends **new** findings to your dashboard. Each finding is reported once, then again only if it is still present 24 hours later.

| Check | What is flagged | Severity |
|---|---|---|
| Crypto-miners | Known miner binaries (xmrig, minerd, ethminer, …) or any process using a `stratum+tcp://` mining pool | High |
| Keyloggers | Known keylogger binaries | High |
| Programs running from temp / Downloads | Executables launched from `/tmp`, `%TEMP%`, `~/Downloads` | Medium |
| Suspicious connections | Established connections to backdoor / C2 / mining-pool ports (4444, 31337, 6667, 3333, …) | Medium–High |
| Risky downloads | Files in Downloads that this OS will run (`.exe`/`.ps1`/`.js` on Windows, `.jar`/`.command` on macOS) | Low |
| **DLP** | Any file in your DLP folders whose SHA-256 matches a rule from your dashboard | Rule's severity |

DLP rule actions: `log`, `warn`, `quarantine`, `block` (block = quarantine). Quarantined files are moved to `~/FalconCore/Quarantine` (owner-only permissions) and can be restored.

## 🎛️ Configuration

The agent creates its config at:
- **Linux/macOS**: `~/.config/falconcore/agent.json` (mode 600)
- **Windows**: `%APPDATA%\FalconCore\agent.json`

```json
{
  "server_url": "https://falconcore.io",
  "scan_interval": 300,
  "dlp_paths": ["~/Downloads", "~/Desktop", "~/Documents"],
  "dlp_max_file_mb": 200,
  "dlp_max_files": 20000,
  "realert_hours": 24
}
```

`agent_id` / `api_key` are written there on enrollment. File hashes are cached in `agent-state.json` next to it, so unchanged files are not re-read.

## 🔧 Advanced Usage

### **Command Line Options**

```bash
falconcore-agent --token TOKEN      # enroll with your dashboard token
falconcore-agent --console          # run without the system tray
falconcore-agent --once             # one scan, print findings, exit (add --json for JSON)
falconcore-agent --server URL       # self-hosted server
falconcore-agent --config PATH      # alternate config file
falconcore-agent --version

falconcore-agent quarantine list            # what has been quarantined
falconcore-agent quarantine restore 6ede6e73   # put a file back (id or 4+ char prefix)
```

A restored file is not quarantined again unless its contents change.

Tracing is optional: `pip install "falconcore-agent[tracing]"` and set `FALCONCORE_TRACING=1`.

### **Python**

```python
from falconcore_agent import FalconCoreAgent

agent = FalconCoreAgent(enroll_token="fce_your_token")  # server defaults to https://falconcore.io
agent.scan_interval = 600  # seconds

if agent.register_agent():
    agent.start_monitoring()  # runs in a background thread
```

## 🔒 Security & Privacy

- Talks only to your FalconCore server over HTTPS, authenticated with a per-device API key (stored mode 600).
- Sends findings (process name/path, remote address, file path and SHA-256), never file contents.
- Runs as a standard user; no administrator rights needed. On macOS, system-wide network inspection needs root, so without it only your own processes' connections are checked.
- Update checks query PyPI; updates are only installed when you choose "Install update" in the tray.

## 📈 Requirements

- **Python**: 3.8+
- **OS**: macOS, Windows, Linux
- **Network**: HTTPS outbound to your FalconCore server

## 🛠️ Development

```bash
# Clone repository
cd falconcore-agent

# Install in development mode
pip install -e ".[dev]"

# Run tests
pytest

# Build package
python -m build
```

## 📄 License

MIT License - see LICENSE file for details.

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests
5. Submit a pull request

## 📞 Support

- **Dashboard & docs**: https://falconcore.io/docs/agent
- **Email**: support@falconcore.io
- **Enterprise Support**: Contact your FalconCore administrator

---

**⚡ Enterprise cybersecurity made simple. Deploy in minutes, protect immediately.**