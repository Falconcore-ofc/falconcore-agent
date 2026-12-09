import hashlib
import json
import os
import plistlib
import sys

import pytest

import falconcore_agent.main as m
from falconcore_agent import quarantine as q
from falconcore_agent import service
from falconcore_agent.detection import Finding, classify_connection, classify_process, is_ignored, load_ignores


@pytest.fixture
def agent(tmp_path, monkeypatch):
    home = tmp_path / "home"; (home / "Documents").mkdir(parents=True); (home / "Downloads").mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))  # Windows
    monkeypatch.setattr(q, "QUARANTINE_DIR", str(home / "FalconCore/Quarantine"))
    monkeypatch.setattr(q, "METADATA_FILE", str(home / "FalconCore/quarantine_metadata.json"))
    a = m.FalconCoreAgent(config_file=str(tmp_path / "cfg" / "agent.json"), server_url="http://localhost:9")
    a.dlp_paths = [str(home / "Documents"), str(home / "Downloads")]
    return a, home


# ---------------------------------------------------------------- exclusions

def test_ignore_by_rule_process_path_and_remote(tmp_path):
    ign = load_ignores({"ignore_rules": ["file.risky_download"], "ignore_processes": ["XMRig"],
                        "ignore_paths": [str(tmp_path / "lab")], "ignore_remote": ["10.0.0.5:4444", ":6667"]})
    assert is_ignored(Finding("file", "file.risky_download", "low", "t", "k", {"path": "/x/a.jar"}), ign)
    assert is_ignored(classify_process("xmrig"), ign)
    assert is_ignored(classify_process("tool", exe=str(tmp_path / "lab" / "bin" / "tool"),
                                       temp_dirs=[str(tmp_path).lower() + os.sep]), ign)
    assert is_ignored(classify_connection("10.0.0.5", 4444), ign)
    assert is_ignored(classify_connection("8.8.8.8", 6667), ign)
    assert not is_ignored(classify_connection("10.0.0.6", 4444), ign)
    # a path prefix must match a whole folder name, not a partial one
    assert not is_ignored(Finding("file", "file.x", "low", "t", "k", {"path": str(tmp_path / "laboratory" / "a")}), ign)


def test_no_ignores_configured():
    ign = load_ignores({})
    assert not is_ignored(classify_process("xmrig"), ign)


def test_scan_drops_excluded_findings(agent, monkeypatch):
    a, home = agent
    (home / "Downloads" / "tool.jar").write_bytes(b"PK")
    monkeypatch.setattr("falconcore_agent.detection.platform.system", lambda: "Darwin")
    a.ignores = load_ignores({"ignore_rules": ["file.risky_download"]})
    monkeypatch.setattr(a, "scan_processes", lambda: [])
    monkeypatch.setattr(a, "scan_network", lambda: [])
    monkeypatch.setattr(a, "scan_persistence", lambda: [])
    monkeypatch.setattr(a, "scan_behavior", lambda: [])
    monkeypatch.setattr(a, "submit_scan_results", lambda d: True)
    assert a.run_security_scan() == []
    assert a.ignored_count == 1


# ---------------------------------------------------------------- DLP de-duplication and retry

def test_dlp_log_rule_reported_once_per_realert_window(agent, monkeypatch):
    a, home = agent
    doc = home / "Documents" / "plan.pdf"; doc.write_bytes(b"plan")
    digest = hashlib.sha256(b"plan").hexdigest()
    a.dlp_enabled = True
    a.dlp_rules = [{"id": "r1", "ruleType": "file_hash", "ruleValue": digest, "description": "Plan", "action": "log"}]
    reports = []
    a.report_dlp_violation = lambda v: reports.append(v) or True
    monkeypatch.setattr(a, "scan_processes", lambda: [])
    monkeypatch.setattr(a, "scan_network", lambda: [])
    monkeypatch.setattr(a, "scan_persistence", lambda: [])
    monkeypatch.setattr(a, "scan_behavior", lambda: [])
    monkeypatch.setattr(a, "submit_scan_results", lambda d: True)
    a.run_security_scan(); a.run_security_scan(); a.run_security_scan()
    assert len(reports) == 1
    assert a.threat_count == 1  # still shown as an active finding


def test_legacy_alert_action_is_warn(agent):
    a, home = agent
    doc = home / "Documents" / "x.txt"; doc.write_bytes(b"x")
    digest = hashlib.sha256(b"x").hexdigest()
    a.dlp_enabled = True
    a.dlp_rules = [{"id": "r", "ruleType": "file_hash", "ruleValue": digest, "description": "X", "action": "alert"}]
    a.report_dlp_violation = lambda v: True
    v = a.check_dlp_violations(str(doc), digest)
    assert v["actionTaken"] == "warn" and v["actionStatus"] == "success" and doc.exists()


def test_failed_reports_are_retried_and_cleared(agent):
    a, home = agent
    a.api_key = "k"
    path = a.failed_reports_file()
    a.store_failed_violation_report({"ruleId": "1"})
    a.store_failed_violation_report({"ruleId": "2"})
    # offline: nothing sent, both kept, only the first attempt counted
    a.report_dlp_violation = lambda v: False
    assert a.retry_failed_violation_reports() == 0
    kept = json.load(open(path))
    assert [e["violation"]["ruleId"] for e in kept] == ["1", "2"]
    assert [e["retry_count"] for e in kept] == [1, 0]
    # back online: both sent, file removed
    a.report_dlp_violation = lambda v: True
    assert a.retry_failed_violation_reports() == 2
    assert not (home / "FalconCore" / "failed_violation_reports.json").exists()


def test_failed_reports_dropped_after_max_retries(agent):
    a, _ = agent
    a.api_key = "k"
    a.store_failed_violation_report({"ruleId": "bad"})
    a.report_dlp_violation = lambda v: False
    for _ in range(3):
        a.retry_failed_violation_reports(max_retries=3)
    assert a.retry_failed_violation_reports(max_retries=3) == 0
    assert not __import__("os").path.exists(a.failed_reports_file())


# ---------------------------------------------------------------- CLI

def test_once_fail_on(agent, monkeypatch, capsys):
    a, home = agent
    monkeypatch.setattr(m, "FalconCoreAgent", lambda **kw: a)
    monkeypatch.setattr(a, "register_agent", lambda: False)
    monkeypatch.setattr(a, "run_security_scan",
                        lambda: [Finding("file", "file.risky_download", "low", "t", "k", {})])
    with pytest.raises(SystemExit) as e:
        m.main(["--once", "--fail-on", "low"])
    assert e.value.code == 2
    with pytest.raises(SystemExit) as e:
        m.main(["--once", "--fail-on", "high"])
    assert e.value.code == 0


def test_unenroll_removes_credentials_only(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(service, "status", lambda: "not installed")
    cfg = tmp_path / "agent.json"
    cfg.write_text(json.dumps({"agent_id": "a", "api_key": "k", "enroll_token": "t", "scan_interval": 60}))
    with pytest.raises(SystemExit) as e:
        m.main(["unenroll", "--config", str(cfg)])
    assert e.value.code == 0
    assert json.loads(cfg.read_text()) == {"scan_interval": 60}


def test_status_offline(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.setattr(q, "METADATA_FILE", str(tmp_path / "none.json"))
    monkeypatch.setattr(service, "status", lambda: "not installed")
    cfg = tmp_path / "agent.json"
    cfg.write_text(json.dumps({"agent_id": "abc", "api_key": "k", "server_url": "https://example.test"}))
    with pytest.raises(SystemExit) as e:
        m.main(["status", "--offline", "--config", str(cfg)])
    out = capsys.readouterr().out
    assert e.value.code == 0
    assert "Enrolled:   yes, agent abc" in out and "https://example.test" in out
    assert "k" not in out.split("Server:")[1].split("\n")[0]  # API key never printed


# ---------------------------------------------------------------- service files

@pytest.mark.skipif(sys.platform == "win32", reason="POSIX paths")
def test_launchd_plist_is_valid_and_escaped():
    cmd = service.agent_command("/Users/a b/&cfg.json", python="/usr/bin/python3")
    data = plistlib.loads(service.launchd_plist(cmd, "/tmp/log & more.log").encode())
    assert data["Label"] == "io.falconcore.agent"
    assert data["ProgramArguments"] == ["/usr/bin/python3", "-m", "falconcore_agent", "--console",
                                        "--config", "/Users/a b/&cfg.json"]
    assert data["StandardOutPath"] == "/tmp/log & more.log"
    assert data["RunAtLoad"] is True


def test_systemd_unit_quotes_paths():
    unit = service.systemd_unit(["/opt/my env/bin/python", "-m", "falconcore_agent", "--console"])
    assert "ExecStart='/opt/my env/bin/python' -m falconcore_agent --console" in unit
    assert "Restart=on-failure" in unit and "WantedBy=default.target" in unit


def test_windows_install_only_prints_command():
    ok, msg = service.install(system="Windows")
    assert not ok and "schtasks /Create /SC ONLOGON" in msg


def test_messages_survive_non_utf8_output():
    import io
    buf = io.TextIOWrapper(io.BytesIO(), encoding="cp1252")
    old = sys.stdout
    sys.stdout = buf
    try:
        m._safe_console()
        print("🦅 FalconCore Agent")
        buf.flush()
    finally:
        sys.stdout = old
    assert buf.buffer.getvalue() == "? FalconCore Agent\n".encode().replace(b"\n", os.linesep.encode())
