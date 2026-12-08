# 🦅 FalconCore Security Agent

Enterprise-grade cybersecurity threat intelligence agent with cross-platform system tray integration.

## 🛡️ Features

- **Real-time Threat Detection**: Advanced threat intelligence from AlienVault OTX
- **DLP (Data Loss Prevention)**: File quarantine and hash-based detection
- **Cross-Platform System Tray**: Native GUI integration on Windows, macOS, and Linux
- **MITRE ATT&CK Framework**: Advanced threat categorization and detection
- **OpenTelemetry Tracing**: Enterprise observability and monitoring
- **Automatic Updates**: Self-updating from PyPI
- **Zero-Configuration**: One-line installation and setup

## 🚀 Quick Installation

```bash
pip install falconcore-agent

# link the device to your free dashboard (token from https://falconcore.io/dashboard/agents)
falconcore-agent --token fce_your_token
```

Run without the system tray (servers, services): add `--console`.
Agents 2.1.x can't send a token; set their server URL to `https://falconcore.io/e/<your-token>` instead.

## 📊 What It Does

- **🔍 Continuous Monitoring**: Scans system logs, network activity, and file operations
- **🚨 Threat Alerts**: Real-time notifications for suspicious activities  
- **📈 Intelligence Gathering**: Connects to threat intelligence feeds
- **🔐 File Quarantine**: Automatic isolation of detected malicious files
- **📱 System Tray Interface**: Easy access via system tray menu
- **☁️ Cloud Reporting**: Centralized threat intelligence dashboard

## 🎛️ Configuration

The agent automatically creates configuration at:
- **Linux/macOS**: `~/.config/falconcore/agent.json` (mode 600)
- **Windows**: `%APPDATA%/FalconCore/agent.json`

```json
{
  "server_url": "https://falconcore.io",
  "api_key": "auto-generated",
  "scan_interval": 300,
  "enable_system_tray": true,
  "auto_update": true
}
```

## 🔧 Advanced Usage

### **Command Line Options**

```bash
falconcore-agent --token TOKEN      # enroll with your dashboard token
falconcore-agent --console          # run without the system tray
falconcore-agent --server URL       # self-hosted server
falconcore-agent --config PATH      # alternate config file
falconcore-agent --version
```

Tracing is optional: `pip install "falconcore-agent[tracing]"` and set `FALCONCORE_TRACING=1`.

### **Manual Configuration**

```python
from falconcore_agent import FalconCoreAgent

agent = FalconCoreAgent(enroll_token="fce_your_token")  # server defaults to https://falconcore.io
agent.scan_interval = 600  # seconds

if agent.register_agent():
    agent.start_monitoring()  # runs in a background thread
```

## 🏢 Enterprise Features

- **Multi-tenant Architecture**: Support for multiple companies/organizations
- **API Key Management**: Secure authentication and authorization
- **Compliance Monitoring**: SOX, GDPR, HIPAA compliance checking
- **Behavioral Analysis**: ML-powered anomaly detection
- **Dark Web Monitoring**: Breach and credential monitoring
- **Distributed Tracing**: Full observability with Jaeger/OpenTelemetry

## 🔒 Security

- **Encrypted Communications**: TLS 1.3 for all API communications
- **Secure Quarantine**: Files quarantined with 700 permissions
- **API Token Rotation**: Automatic key rotation and management
- **Zero Trust Architecture**: All communications authenticated and encrypted

## 📈 Requirements

- **Python**: 3.8+ (automatically managed in system tray installations)
- **Memory**: 50MB typical usage
- **Network**: HTTPS outbound for threat intelligence feeds
- **Permissions**: Standard user (no administrator required)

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