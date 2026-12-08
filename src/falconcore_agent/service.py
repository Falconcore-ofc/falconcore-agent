"""Run the agent in the background at login.

macOS: a per-user LaunchAgent (~/Library/LaunchAgents/io.falconcore.agent.plist)
Linux: a systemd user unit (~/.config/systemd/user/falconcore-agent.service)
Windows: prints the Task Scheduler command to run (not executed automatically)

No administrator rights are needed; the agent runs as the logged-in user.
"""

import os
import platform
import shlex
import subprocess
import sys
from xml.sax.saxutils import escape

LABEL = "io.falconcore.agent"
UNIT = "falconcore-agent.service"
TASK = "FalconCore Agent"


def agent_command(config_file=None, python=None):
    cmd = [python or sys.executable, "-m", "falconcore_agent", "--console"]
    if config_file:
        cmd += ["--config", os.path.abspath(config_file)]
    return cmd


# ---------------------------------------------------------------- macOS (launchd)

def plist_path():
    return os.path.expanduser(f"~/Library/LaunchAgents/{LABEL}.plist")


def log_path():
    return os.path.expanduser("~/Library/Logs/FalconCore/agent.log")


def launchd_plist(cmd, log_file):
    args = "\n".join(f"        <string>{escape(a)}</string>" for a in cmd)
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{LABEL}</string>
    <key>ProgramArguments</key>
    <array>
{args}
    </array>
    <key>EnvironmentVariables</key>
    <dict>
        <key>PYTHONUNBUFFERED</key>
        <string>1</string>
    </dict>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <dict>
        <key>SuccessfulExit</key>
        <false/>
    </dict>
    <key>ThrottleInterval</key>
    <integer>60</integer>
    <key>ProcessType</key>
    <string>Background</string>
    <key>StandardOutPath</key>
    <string>{escape(log_file)}</string>
    <key>StandardErrorPath</key>
    <string>{escape(log_file)}</string>
</dict>
</plist>
"""


# ---------------------------------------------------------------- Linux (systemd --user)

def unit_path():
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config")
    return os.path.join(base, "systemd", "user", UNIT)


def systemd_unit(cmd):
    return f"""[Unit]
Description=FalconCore Security Agent
Documentation=https://github.com/Falconcore-ofc/falconcore-agent
After=network-online.target

[Service]
Type=simple
ExecStart={" ".join(shlex.quote(a) for a in cmd)}
Environment=PYTHONUNBUFFERED=1
Restart=on-failure
RestartSec=60

[Install]
WantedBy=default.target
"""


# ---------------------------------------------------------------- Windows

def windows_command(cmd):
    exe = cmd[0]
    pythonw = os.path.join(os.path.dirname(exe), "pythonw.exe")
    if os.path.exists(pythonw):
        cmd = [pythonw] + cmd[1:]
    tr = subprocess.list2cmdline(cmd)
    return f'schtasks /Create /SC ONLOGON /TN "{TASK}" /TR "{tr.replace(chr(34), chr(92) + chr(34))}" /RL LIMITED /F'


# ---------------------------------------------------------------- actions

def _run(args):
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=30)
        return r.returncode, (r.stdout + r.stderr).strip()
    except (OSError, subprocess.TimeoutExpired) as e:
        return 1, str(e)


def install(config_file=None, system=None):
    system = system or platform.system()
    cmd = agent_command(config_file)
    if system == "Darwin":
        path = plist_path()
        os.makedirs(os.path.dirname(path), exist_ok=True)
        os.makedirs(os.path.dirname(log_path()), exist_ok=True)
        _run(["launchctl", "unload", path])  # replace an older copy if present
        with open(path, "w") as f:
            f.write(launchd_plist(cmd, log_path()))
        code, out = _run(["launchctl", "load", "-w", path])
        if code != 0:
            return False, f"Wrote {path} but launchctl failed: {out}"
        return True, f"Installed {path}\n   Starts at login and restarts if it crashes. Log: {log_path()}"
    if system == "Linux":
        path = unit_path()
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(systemd_unit(cmd))
        _run(["systemctl", "--user", "daemon-reload"])
        code, out = _run(["systemctl", "--user", "enable", "--now", UNIT])
        if code != 0:
            return False, f"Wrote {path} but systemctl failed: {out}"
        return True, (f"Installed {path}\n   Starts at login. Logs: journalctl --user -u falconcore-agent\n"
                      "   To keep it running while you're logged out: loginctl enable-linger $USER")
    if system == "Windows":
        return False, ("Run this in a Command Prompt to start the agent at login:\n\n   "
                       + windows_command(cmd))
    return False, f"Background service isn't supported on {system}."


def uninstall(system=None):
    system = system or platform.system()
    if system == "Darwin":
        path = plist_path()
        if not os.path.exists(path):
            return True, "Not installed."
        _run(["launchctl", "unload", "-w", path])
        os.remove(path)
        return True, f"Removed {path}"
    if system == "Linux":
        path = unit_path()
        if not os.path.exists(path):
            return True, "Not installed."
        _run(["systemctl", "--user", "disable", "--now", UNIT])
        os.remove(path)
        _run(["systemctl", "--user", "daemon-reload"])
        return True, f"Removed {path}"
    if system == "Windows":
        return False, f'Run this in a Command Prompt:\n\n   schtasks /Delete /TN "{TASK}" /F'
    return False, f"Background service isn't supported on {system}."


def status(system=None):
    system = system or platform.system()
    if system == "Darwin":
        if not os.path.exists(plist_path()):
            return "not installed"
        code, out = _run(["launchctl", "list", LABEL])
        if code != 0:
            return "installed, not loaded"
        return "running" if '"PID"' in out else "installed, not running"
    if system == "Linux":
        if not os.path.exists(unit_path()):
            return "not installed"
        code, out = _run(["systemctl", "--user", "is-active", UNIT])
        return "running" if out == "active" else f"installed, {out or 'inactive'}"
    if system == "Windows":
        code, _ = _run(["schtasks", "/Query", "/TN", TASK])
        return "installed (Task Scheduler)" if code == 0 else "not installed"
    return "unsupported"


def main(argv):
    import argparse
    parser = argparse.ArgumentParser(prog="falconcore-agent service",
                                     description="Start the agent automatically at login (no admin rights needed).")
    sub = parser.add_subparsers(dest="cmd", required=True)
    i = sub.add_parser("install", help="Run the agent in the background at login")
    i.add_argument("--config", help="Path to agent config file")
    sub.add_parser("uninstall", help="Stop and remove the background service")
    sub.add_parser("status", help="Show whether the background service is installed and running")
    args = parser.parse_args(argv)
    if args.cmd == "status":
        print(f"Background service: {status()}")
        return 0
    ok, msg = install(args.config) if args.cmd == "install" else uninstall()
    print(("✅ " if ok else "ℹ️  ") + msg)
    return 0 if ok else 1
