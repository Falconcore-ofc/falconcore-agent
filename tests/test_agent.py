import hashlib
import pytest

import falconcore_agent.main as m
from falconcore_agent import quarantine as q
from falconcore_agent.state import AgentState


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


def test_dlp_matches_any_file_type_outside_downloads(agent):
    a, home = agent
    doc = home / "Documents" / "payroll.xlsx"; doc.write_bytes(b"secret numbers")
    digest = hashlib.sha256(b"secret numbers").hexdigest()
    a.dlp_enabled = True
    a.dlp_rules = [{"id": "r1", "ruleType": "file_hash", "ruleValue": digest.upper(), "description": "Payroll", "action": "log"}]
    a.report_dlp_violation = lambda v: True
    findings = a.scan_files()
    assert [f.rule for f in findings] == ["dlp.file_hash"]
    assert findings[0].details["path"] == str(doc)


def test_block_records_quarantine_path_and_restore_roundtrip(agent, monkeypatch):
    a, home = agent
    doc = home / "Documents" / "leak.txt"; doc.write_bytes(b"leak")
    digest = hashlib.sha256(b"leak").hexdigest()
    a.dlp_enabled = True
    a.dlp_rules = [{"id": "r2", "ruleType": "file_hash", "ruleValue": digest, "description": "Leak", "action": "block"}]
    a.report_dlp_violation = lambda v: True
    v = a.check_dlp_violations(str(doc), digest)
    assert v["actionStatus"] == "success" and not doc.exists()
    assert v["quarantinePath"] and v["quarantinePath"].startswith(a.quarantine_dir)

    # metadata written by the agent is readable by the restore helper
    monkeypatch.setattr(q, "METADATA_FILE", a.quarantine_metadata_file)
    entries = q.load(a.quarantine_metadata_file)
    qid = next(iter(entries))
    ok, msg, path = q.restore(qid[:8], metadata_file=a.quarantine_metadata_file, state=a.state)
    assert ok, msg
    assert doc.read_bytes() == b"leak"
    # restored file is not quarantined again on the next scan
    assert a.check_dlp_violations(str(doc), digest) is None


def test_scan_reports_each_finding_once(agent, monkeypatch):
    a, home = agent
    (home / "Downloads" / "tool.jar").write_bytes(b"PK")
    monkeypatch.setattr("falconcore_agent.detection.platform.system", lambda: "Darwin")
    sent = []
    a.api_key = "k"
    monkeypatch.setattr(a, "scan_processes", lambda: [])
    monkeypatch.setattr(a, "scan_network", lambda: [])
    monkeypatch.setattr(a, "scan_persistence", lambda: [])
    monkeypatch.setattr(a, "scan_behavior", lambda: [])
    monkeypatch.setattr(a, "submit_scan_results", lambda d: sent.append(len(d["new_findings"])) or True)
    a.run_security_scan(); a.run_security_scan()
    assert sent == [1, 0]
    assert a.threat_count == 1
