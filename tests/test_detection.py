from falconcore_agent.detection import classify_process, classify_connection, classify_download


def test_macos_crypto_service_is_not_flagged():
    assert classify_process("CSExattrCryptoService", exe="/System/Library/Frameworks/CSExattrCryptoService") is None
    assert classify_process("CryptoTokenKit") is None


def test_known_miner_name_flagged():
    f = classify_process("xmrig", exe="/home/u/.local/xmrig", pid=42)
    assert f and f.rule == "process.miner_name" and f.severity == "high" and f.score == 80


def test_miner_hidden_behind_innocent_name_caught_by_cmdline():
    f = classify_process("python3", exe="/usr/local/bin/python3",
                         cmdline=["python3", "x.py", "-o", "stratum+tcp://pool.example:3333"])
    assert f and f.rule == "process.miner_cmdline"


def test_allowlisted_words_no_longer_hide_threats():
    # 2.2 cleared anything containing "python"/"test"; a keylogger must still be flagged
    assert classify_process("keylogger-test") is not None
    assert classify_process("python-xmrig") is not None


def test_runs_from_temp():
    f = classify_process("updater", exe="/tmp/updater", temp_dirs=["/tmp/"])
    assert f and f.rule == "process.runs_from_temp"
    assert classify_process("Safari", exe="/Applications/Safari.app/Contents/MacOS/Safari", temp_dirs=["/tmp/"]) is None


def test_network_8080_and_loopback_not_flagged():
    assert classify_connection("93.184.216.34", 8080) is None
    assert classify_connection("127.0.0.1", 4444) is None


def test_network_backdoor_port_flagged_with_port():
    f = classify_connection("203.0.113.9", 4444, pid=7, process_name="nc")
    assert f and f.details["port"] == 4444 and f.severity == "high"


def test_download_classification_is_os_aware():
    assert classify_download("C:/Users/a/Downloads/setup.exe", os_name="Windows") is not None
    assert classify_download("/Users/a/Downloads/setup.exe", os_name="Darwin") is None
    assert classify_download("/Users/a/Downloads/tool.jar", os_name="Darwin") is not None
    assert classify_download("/Users/a/Downloads/report.pdf", os_name="Windows") is None
