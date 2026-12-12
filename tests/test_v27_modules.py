"""Firewall module and console-managed compliance settings (no root, no network)."""
import json
import os
import tempfile
import unittest

from falconcore_agent import firewall as fw
from falconcore_agent import fim


class FakeRunner:
    def __init__(self, privileged=True, fail=None):
        self.privileged, self.admin, self.sudo = privileged, privileged, False
        self.fail = fail
        self.calls = []

    def run(self, cmd, input=None, timeout=60):
        self.calls.append((cmd, input))
        if self.fail and self.fail in cmd:
            return 1, "boom"
        return 0, "Firewall is enabled. (State = 1)" if "--getglobalstate" in cmd else ""


POLICY = {"enabled": True, "ensure_on": True, "default_inbound": "deny", "rules": [
    {"id": "web", "direction": "in", "action": "allow", "protocol": "tcp", "ports": "443", "remote": "any"},
    {"id": "smtp", "direction": "out", "action": "deny", "protocol": "tcp", "ports": "25", "remote": "any"},
    {"id": "all-out", "direction": "out", "action": "deny", "protocol": "any", "ports": "", "remote": "any"},
]}


class TestFirewallRules(unittest.TestCase):
    def test_ports(self):
        self.assertEqual(fw.parse_ports(" 22, 80,8000-8100 "), ["22", "80", "8000-8100"])
        self.assertEqual(fw.parse_ports(""), [])
        for bad in ("0", "70000", "90-80", "ssh", "22;rm -rf /"):
            self.assertIsNone(fw.parse_ports(bad), bad)

    def test_refuses_rules_that_cut_off_the_console(self):
        p, rejected = fw.normalize_policy(POLICY)
        self.assertEqual([r["id"] for r in p["rules"]], ["web", "smtp"])
        self.assertIn("all-out", rejected)
        r, why = fw.normalize_rule({"direction": "out", "action": "deny", "protocol": "tcp", "ports": "1-1000"})
        self.assertIsNone(r)
        r, _ = fw.normalize_rule({"direction": "out", "action": "deny", "protocol": "tcp", "ports": "443",
                                  "remote": "203.0.113.0/24"})
        self.assertEqual(r["remote"], "203.0.113.0/24")   # a specific network is fine

    def test_bad_remote_is_rejected(self):
        self.assertIsNone(fw.normalize_rule({"direction": "in", "remote": "not-an-ip"})[0])

    def test_ssh_guard(self):
        p, _ = fw.normalize_policy(POLICY)
        rules, guarded = fw.with_ssh_guard(p, [22, 2222])
        self.assertEqual(guarded, [22, 2222])
        self.assertEqual(rules[0]["ports"], ["2222"])
        p2 = dict(p, rules=p["rules"] + [{"id": "ssh", "direction": "in", "action": "allow", "protocol": "tcp",
                                           "ports": ["22"], "remote": "any"}])
        self.assertEqual(fw.with_ssh_guard(p2, [22])[1], [])
        self.assertEqual(fw.with_ssh_guard(dict(p, default_inbound="allow"), [22])[1], [])

    def test_renderers(self):
        p, _ = fw.normalize_policy(POLICY)
        rules, _ = fw.with_ssh_guard(p, [22])
        nft = fw.nft_script(p, rules)
        self.assertIn("tcp dport { 443 } accept", nft)
        self.assertIn("tcp dport { 25 } drop", nft)
        self.assertTrue(nft.rstrip().endswith("}"))
        self.assertLess(nft.index("tcp dport { 22 } accept"), nft.index("    drop"))
        pf = fw.pf_rules(p, rules)
        self.assertTrue(pf.rstrip().endswith("block drop in all"))
        win = [" ".join(c) for c in fw.windows_commands(p, rules)]
        self.assertTrue(win[0].startswith("netsh advfirewall firewall delete rule"))
        self.assertIn("netsh advfirewall set allprofiles firewallpolicy blockinbound,allowoutbound", win)
        ipt = fw.iptables_commands(p, rules)
        self.assertIn(["iptables", "-A", "FALCONCORE-FW-IN", "-j", "DROP"], ipt)


class TestFirewallManager(unittest.TestCase):
    def mk(self, d, system="Linux", **kw):
        return fw.Firewall(os.path.join(d, "fw.json"), system=system, runner=FakeRunner(**kw))

    def test_needs_privilege(self):
        with tempfile.TemporaryDirectory() as d:
            f = self.mk(d, privileged=False)
            f.set_policy(POLICY)
            st = f.apply(ssh=[])
            self.assertEqual(st["state"], "needs_privilege")
            self.assertEqual(st["rules"]["web"]["state"], "needs_privilege")
            self.assertEqual(st["rules"]["all-out"]["state"], "rejected")
            self.assertEqual(f.runner.calls, [])

    def test_apply_is_idempotent_and_switch_off_removes(self):
        with tempfile.TemporaryDirectory() as d:
            f = self.mk(d, system="Darwin")
            f.set_policy(POLICY)
            st = f.apply(ssh=[22], now=1000)
            self.assertEqual(st["state"], "applied")
            self.assertEqual(st["sshGuard"], [22])
            n = len(f.runner.calls)
            f.apply(ssh=[22], now=1100)
            self.assertEqual(len(f.runner.calls), n)       # nothing changed, nothing run
            f.apply(ssh=[22], now=1000 + fw.REAPPLY_SECONDS + 1)
            self.assertGreater(len(f.runner.calls), n)     # periodic re-apply fixes drift
            f.set_policy({"enabled": False})
            st = f.apply(now=99999)
            self.assertEqual(st["state"], "off")
            self.assertIn(["pfctl", "-a", fw.PF_ANCHOR, "-F", "rules"], [c for c, _ in f.runner.calls])

    def test_failure_is_reported(self):
        with tempfile.TemporaryDirectory() as d:
            f = self.mk(d, system="Windows", fail="add")
            f.set_policy(POLICY)
            st = f.apply(ssh=[])
            self.assertEqual(st["state"], "failed")
            self.assertTrue(st["message"].startswith("netsh"))


class TestFimNewRoots(unittest.TestCase):
    def test_new_paths_are_baselined_not_reported(self):
        with tempfile.TemporaryDirectory() as d:
            a, b = os.path.join(d, "a"), os.path.join(d, "b")
            os.mkdir(a), os.mkdir(b)
            open(os.path.join(a, "x"), "w").write("1")
            open(os.path.join(b, "y"), "w").write("1")
            state = os.path.join(d, "s.json")
            fim.IntegrityMonitor(state, paths=[a]).run(now=1)
            findings, _ = fim.IntegrityMonitor(state, paths=[a, b]).run(now=10_000)   # module added path b
            self.assertEqual(findings, [])
            open(os.path.join(b, "z"), "w").write("new")
            findings, _ = fim.IntegrityMonitor(state, paths=[a, b]).run(now=20_000)
            self.assertEqual([f.rule for f in findings], ["fim.added"])


class FakeAgent:
    agent_id, api_key, server_url = "a1", None, "http://x"
    av = None

    def is_ignored(self, f):
        return False


class TestConsoleSettings(unittest.TestCase):
    def test_apply_console_rebuilds_engines_and_persists(self):
        from falconcore_agent.protection import Protection
        with tempfile.TemporaryDirectory() as d:
            p = Protection(FakeAgent(), d, {"fim_enabled": False, "rootcheck_enabled": False})
            self.assertIsNone(p.fim)
            changed = p.apply_console({"frameworks": ["pci"], "settings": {
                "fim_enabled": True, "fim_interval_hours": "0.5", "fim_extra_paths": [d], "rootcheck_enabled": True,
                "not_a_setting": 1, "av_enabled": None}, "firewall": POLICY})
            self.assertTrue(changed)
            self.assertIsNotNone(p.fim)
            self.assertIn(d, p.fim.paths)
            self.assertEqual(p.fim.interval, 0.5 * 3600)   # console tightened 1 h -> 30 min
            self.assertTrue(p.rootcheck_enabled)
            self.assertNotIn("not_a_setting", p.console["settings"])
            self.assertEqual(p.status()["frameworks"], ["pci"])
            self.assertTrue(p.firewall.policy["enabled"])
            # survives a restart
            p2 = Protection(FakeAgent(), d, {"fim_enabled": False})
            self.assertIsNotNone(p2.fim)
            self.assertFalse(p2.apply_console(json.loads(json.dumps(p.console))))

    def test_console_only_tightens(self):
        from falconcore_agent.protection import Protection
        with tempfile.TemporaryDirectory() as d:
            p = Protection(FakeAgent(), d, {"fim_interval_hours": 2, "behavior_enabled": True, "fim_paths": [d]})
            p.apply_console({"settings": {"fim_interval_hours": 24, "logwatch_interval_minutes": 15,
                                          "behavior_enabled": False, "rootcheck_interval_hours": 6}})
            self.assertEqual(p.fim.interval, 2 * 3600)          # 24 h from a module doesn't loosen local 2 h
            self.assertTrue(p.cfg["behavior_enabled"])           # a module can't switch an engine off
            self.assertEqual(p.rootcheck_interval, 6 * 3600)     # default 12 h tightened to 6 h
            self.assertLessEqual(p.log_interval, 15 * 60)

    def test_local_opt_out(self):
        from falconcore_agent.protection import Protection
        with tempfile.TemporaryDirectory() as d:
            p = Protection(FakeAgent(), d, {"fim_enabled": False, "console_managed": False})
            p.apply_console({"settings": {"fim_enabled": True}})
            self.assertIsNone(p.fim)


if __name__ == "__main__":
    unittest.main()


class TestPeFeatures(unittest.TestCase):
    def test_non_pe_and_broken_pe(self):
        from falconcore_agent import ml_pe
        v = ml_pe.file_vector(b"%PDF-1.7\n" + b"x" * 5000)
        self.assertEqual(len(v), ml_pe.DIM)
        self.assertEqual(v[2], 0.0)                         # general.is_pe
        self.assertTrue(all(x == 0 for x in v[696:]))       # no PE groups
        v = ml_pe.file_vector(b"MZ" + b"\x00" * 300)        # MZ but not a parseable PE
        self.assertEqual(v[2], 0.0)

    def test_v2_model_is_used_when_bundled(self):
        import gzip
        from falconcore_agent import ml, ml_pe
        with tempfile.TemporaryDirectory() as d:
            # one tree: split on general.is_pe (index 2); PE -> +3, else -3
            m = {"format": 2, "dim": ml_pe.DIM, "threshold": 0.5,
                 "trees": [[[2, 0.5, 1, 2, 0.0], [-1, 0.0, 0, 0, -3.0], [-1, 0.0, 0, 0, 3.0]]]}
            path = os.path.join(d, "v2.json.gz")
            with gzip.open(path, "wt") as f:
                json.dump(m, f)
            mdl = ml.TreeModel.load(path)
            self.assertEqual(mdl.dim, ml_pe.DIM)
            pdf = os.path.join(d, "a.pdf")
            open(pdf, "wb").write(b"%PDF-1.4\n" + b"y" * 3000)
            self.assertLess(ml.score_file(pdf, mdl), 0.1)
            self.assertIsNone(ml.score_file(os.path.join(d, "missing"), mdl))
