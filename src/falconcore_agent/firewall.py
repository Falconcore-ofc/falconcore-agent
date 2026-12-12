"""Endpoint firewall module, managed from the falconcore.io console.

The console sends one policy per device (organization-wide, optionally narrowed per device):

  {"enabled": true, "ensure_on": true, "default_inbound": "deny" | "allow",
   "rules": [{"id": "...", "direction": "in" | "out", "action": "allow" | "deny",
              "protocol": "tcp" | "udp" | "any", "ports": "22,443,8000-8100" or "", "remote": "any" or CIDR}]}

What the agent does with it:
  * ensure_on turns the OS firewall on: the macOS application firewall, Windows Defender Firewall
    on every profile. On Linux the agent's own nftables table is the firewall.
  * rules and the inbound default go into a set the agent owns and rewrites as a whole: an nftables
    table (inet falconcore_fw) or an iptables chain on Linux, a pf anchor on macOS, rules named
    "FalconCore Firewall" on Windows. Nothing else on the host is touched.

Safety: with default_inbound "deny", established connections and loopback stay open, and if sshd is
listening and no rule allows its port, the agent allows it anyway and says so (no remote lock-out).
Outbound "deny" rules that would cover HTTPS to any address are refused, since they would cut the
agent off from the console. Changes need administrator rights, like the sinkhole.
"""

import hashlib
import ipaddress
import json
import os
import platform
import re
import shutil
import time

from .response import Runner

PF_ANCHOR = "com.apple/falconcore-fw"
WIN_RULE = "FalconCore Firewall"
NFT_TABLE = "falconcore_fw"
REAPPLY_SECONDS = 6 * 3600   # put the rules back if something else removed them
PORTS_RE = re.compile(r"^\d{1,5}(-\d{1,5})?$")


def parse_ports(spec):
    """'22, 80,8000-8100' -> ['22', '80', '8000-8100'] or None if invalid. '' -> []."""
    spec = (spec or "").replace(" ", "")
    if not spec:
        return []
    out = []
    for p in spec.split(","):
        if not PORTS_RE.match(p):
            return None
        a, _, b = p.partition("-")
        lo, hi = int(a), int(b or a)
        if not (1 <= lo <= hi <= 65535):
            return None
        out.append(f"{lo}-{hi}" if hi != lo else str(lo))
    return out[:20]


def _covers(ports, port):
    if not ports:
        return True
    for p in ports:
        a, _, b = p.partition("-")
        if int(a) <= port <= int(b or a):
            return True
    return False


def normalize_rule(r):
    """A console rule -> clean dict, or (None, reason)."""
    if not isinstance(r, dict):
        return None, "not a rule"
    d, a, proto = str(r.get("direction", "in")).lower(), str(r.get("action", "allow")).lower(), \
        str(r.get("protocol", "tcp")).lower()
    if d not in ("in", "out") or a not in ("allow", "deny") or proto not in ("tcp", "udp", "any"):
        return None, "bad direction, action or protocol"
    ports = parse_ports(str(r.get("ports") or ""))
    if ports is None:
        return None, "bad ports"
    remote = str(r.get("remote") or "any").strip().lower()
    if remote not in ("any", ""):
        try:
            remote = str(ipaddress.ip_network(remote, strict=False))
        except ValueError:
            return None, "bad remote address"
    else:
        remote = "any"
    if d == "out" and a == "deny" and remote in ("any", "0.0.0.0/0", "::/0") and proto in ("tcp", "any") \
            and _covers(ports, 443):
        return None, "refused: blocks HTTPS to every address, which would cut this device off from the console"
    return {"id": str(r.get("id") or hashlib.sha1(json.dumps(r, sort_keys=True).encode()).hexdigest()[:12]),
            "direction": d, "action": a, "protocol": proto, "ports": ports, "remote": remote}, None


def normalize_policy(p):
    p = p if isinstance(p, dict) else {}
    rules, rejected = [], {}
    for raw in (p.get("rules") or [])[:200]:
        r, why = normalize_rule(raw)
        if r:
            rules.append(r)
        else:
            rid = str(raw.get("id")) if isinstance(raw, dict) and raw.get("id") else None
            if rid:
                rejected[rid] = why
    return {"enabled": bool(p.get("enabled")), "ensure_on": bool(p.get("ensure_on", True)),
            "default_inbound": "deny" if p.get("default_inbound") == "deny" else "allow",
            "rules": rules}, rejected


def ssh_ports(psutil=None):
    """TCP ports sshd is listening on (empty when it isn't running or can't be seen)."""
    try:
        psutil = psutil or __import__("psutil")
        ports = set()
        for c in psutil.net_connections(kind="tcp"):
            if c.status != "LISTEN" or not c.laddr:
                continue
            name = ""
            if c.pid:
                try:
                    name = psutil.Process(c.pid).name()
                except Exception:
                    pass
            if "sshd" in name or (not c.pid and c.laddr.port == 22):
                ports.add(c.laddr.port)
        return sorted(ports)
    except Exception:
        return []


def with_ssh_guard(policy, ssh):
    """Returns (rules, guarded ports): adds an inbound allow for sshd when default-deny would block it."""
    rules = list(policy["rules"])
    guarded = []
    if policy["default_inbound"] != "deny":
        return rules, guarded
    for port in ssh:
        allowed = any(r["direction"] == "in" and r["action"] == "allow" and r["protocol"] in ("tcp", "any")
                      and r["remote"] == "any" and _covers(r["ports"], port) for r in rules)
        if not allowed:
            rules.insert(0, {"id": f"ssh-guard-{port}", "direction": "in", "action": "allow", "protocol": "tcp",
                             "ports": [str(port)], "remote": "any"})
            guarded.append(port)
    return rules, guarded


# ---------------------------------------------------------------------------- renderers (pure)

def _nft_rule(r):
    hook = "saddr" if r["direction"] == "in" else "daddr"
    parts = []
    if r["remote"] != "any":
        fam = "ip6" if ":" in r["remote"] else "ip"
        parts.append(f"{fam} {hook} {r['remote']}")
    if r["ports"]:
        ports = "{ " + ", ".join(r["ports"]) + " }"
        if r["protocol"] == "any":
            parts.append(f"meta l4proto {{ tcp, udp }} th dport {ports}")
        else:
            parts.append(f"{r['protocol']} dport {ports}")
    elif r["protocol"] != "any":
        parts.append(f"meta l4proto {r['protocol']}")
    parts.append("accept" if r["action"] == "allow" else "drop")
    return " ".join(parts)


def nft_script(policy, rules):
    ins = [_nft_rule(r) for r in rules if r["direction"] == "in"]
    outs = [_nft_rule(r) for r in rules if r["direction"] == "out"]
    lines = [f"table inet {NFT_TABLE} {{}}", f"delete table inet {NFT_TABLE}", f"table inet {NFT_TABLE} {{",
             "  chain input {", "    type filter hook input priority 10; policy accept;",
             "    ct state established,related accept", "    iif lo accept"]
    lines += [f"    {x}" for x in ins]
    if policy["default_inbound"] == "deny":
        lines += ["    meta l4proto { icmp, ipv6-icmp } accept", "    drop"]
    lines += ["  }", "  chain output {", "    type filter hook output priority 10; policy accept;"]
    lines += [f"    {x}" for x in outs]
    lines += ["  }", "}"]
    return "\n".join(lines) + "\n"


def iptables_commands(policy, rules):
    """Fallback without nftables: one chain per direction, IPv4 and IPv6."""
    cmds = []
    for tool in ("iptables", "ip6tables"):
        v6 = tool == "ip6tables"
        for chain, hook in (("FALCONCORE-FW-IN", "INPUT"), ("FALCONCORE-FW-OUT", "OUTPUT")):
            cmds += [[tool, "-N", chain], [tool, "-F", chain], [tool, "-C", hook, "-j", chain]]
        cmds.append([tool, "-A", "FALCONCORE-FW-IN", "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"])
        cmds.append([tool, "-A", "FALCONCORE-FW-IN", "-i", "lo", "-j", "ACCEPT"])
        for r in rules:
            if r["remote"] != "any" and (":" in r["remote"]) != v6:
                continue
            chain = "FALCONCORE-FW-IN" if r["direction"] == "in" else "FALCONCORE-FW-OUT"
            base = [tool, "-A", chain]
            if r["remote"] != "any":
                base += ["-s" if r["direction"] == "in" else "-d", r["remote"]]
            target = ["-j", "ACCEPT" if r["action"] == "allow" else "DROP"]
            protos = ["tcp", "udp"] if r["protocol"] == "any" and r["ports"] else \
                ([] if r["protocol"] == "any" else [r["protocol"]])
            if not protos:
                cmds.append(base + target)
            for pr in protos:
                if r["ports"]:
                    cmds.append(base + ["-p", pr, "-m", "multiport", "--dports",
                                        ",".join(p.replace("-", ":") for p in r["ports"])] + target)
                else:
                    cmds.append(base + ["-p", pr] + target)
        if policy["default_inbound"] == "deny":
            cmds.append([tool, "-A", "FALCONCORE-FW-IN", "-p", "ipv6-icmp" if v6 else "icmp", "-j", "ACCEPT"])
            cmds.append([tool, "-A", "FALCONCORE-FW-IN", "-j", "DROP"])
    return cmds


def pf_rules(policy, rules):
    out = ["pass in quick on lo0 all"]
    for r in rules:
        verb = "pass" if r["action"] == "allow" else "block drop"
        d = r["direction"]
        protos = ["tcp", "udp"] if r["protocol"] == "any" and r["ports"] else \
            ([] if r["protocol"] == "any" else [r["protocol"]])
        remote = "any" if r["remote"] == "any" else r["remote"]
        src, dst = (remote, "any") if d == "in" else ("any", remote)
        port = (" port { " + " ".join(p.replace("-", ":") for p in r["ports"]) + " }") if r["ports"] else ""
        for pr in protos or [None]:
            proto = f" proto {pr}" if pr else ""
            out.append(f"{verb} {d} quick{proto} from {src} to {dst}{port}")
    if policy["default_inbound"] == "deny":
        out += ["pass out all keep state", "pass in quick proto { icmp, icmp6 } all", "block drop in all"]
    return "\n".join(out) + "\n"


def windows_commands(policy, rules):
    cmds = [["netsh", "advfirewall", "firewall", "delete", "rule", f"name={WIN_RULE}"]]
    if policy["ensure_on"]:
        cmds.append(["netsh", "advfirewall", "set", "allprofiles", "state", "on"])
    if policy["default_inbound"] == "deny":
        cmds.append(["netsh", "advfirewall", "set", "allprofiles", "firewallpolicy", "blockinbound,allowoutbound"])
    for r in rules:
        protos = ["TCP", "UDP"] if r["protocol"] == "any" and r["ports"] else \
            (["any"] if r["protocol"] == "any" else [r["protocol"].upper()])
        for pr in protos:
            c = ["netsh", "advfirewall", "firewall", "add", "rule", f"name={WIN_RULE}", f"dir={r['direction']}",
                 f"action={'allow' if r['action'] == 'allow' else 'block'}", f"protocol={pr}", "enable=yes"]
            if r["ports"]:
                c.append(f"{'localport' if r['direction'] == 'in' else 'remoteport'}={','.join(r['ports'])}")
            if r["remote"] != "any":
                c.append(f"remoteip={r['remote']}")
            cmds.append(c)
    return cmds


# ---------------------------------------------------------------------------- manager

class Firewall:
    def __init__(self, state_path, system=None, runner=None):
        self.state_path = state_path
        self.system = system or platform.system()
        self._runner = runner
        self.policy = {"enabled": False, "ensure_on": True, "default_inbound": "allow", "rules": []}
        self.rejected = {}
        self.status = {"state": "off", "message": None, "at": None, "rules": {}, "sshGuard": [], "hostFirewall": None}
        self.applied_hash = None
        self.applied_at = 0.0
        try:
            with open(state_path) as f:
                d = json.load(f)
            self.policy = d.get("policy") or self.policy
            self.status = d.get("status") or self.status
            self.applied_hash = d.get("applied_hash")
            self.applied_at = float(d.get("applied_at") or 0)
        except (OSError, ValueError):
            pass

    @property
    def runner(self):
        if self._runner is None:
            self._runner = Runner(self.system)
        return self._runner

    def save(self):
        tmp = self.state_path + ".tmp"
        try:
            with open(tmp, "w") as f:
                json.dump({"policy": self.policy, "status": self.status, "applied_hash": self.applied_hash,
                           "applied_at": self.applied_at}, f)
            os.replace(tmp, self.state_path)
        except OSError:
            pass

    def set_policy(self, raw):
        self.policy, self.rejected = normalize_policy(raw)
        self.save()

    def apply(self, force=False, now=None, ssh=None):
        now = now or time.time()
        p = self.policy
        if not p["enabled"]:
            if self.applied_hash:   # module switched off: take our rules away, leave the OS firewall as it is
                err = self._remove() if self.runner.privileged else "needs administrator rights to remove the rules"
                if not err:
                    self.applied_hash = None
                self.status = {"state": "off" if not err else "failed", "message": err, "at": now, "rules": {},
                               "sshGuard": [], "hostFirewall": self.status.get("hostFirewall")}
            else:
                self.status.update({"state": "off", "message": None, "rules": {}})
            self.save()
            return self.status
        rules, guarded = with_ssh_guard(p, ssh if ssh is not None else ssh_ports())
        digest = hashlib.sha256(json.dumps([p, rules], sort_keys=True).encode()).hexdigest()
        rule_states = {rid: {"state": "rejected", "message": why} for rid, why in self.rejected.items()}
        if not force and digest == self.applied_hash and now - self.applied_at < REAPPLY_SECONDS:
            return self.status
        if not self.runner.privileged:
            msg = ("needs administrator rights: run the agent as root/Administrator, allow passwordless sudo, "
                   "or run `sudo falconcore-agent firewall apply`")
            for r in p["rules"]:
                rule_states[r["id"]] = {"state": "needs_privilege", "message": None}
            self.status = {"state": "needs_privilege", "message": msg, "at": now, "rules": rule_states,
                           "sshGuard": guarded, "hostFirewall": self.status.get("hostFirewall"),
                           "defaultInbound": p["default_inbound"]}
            self.save()
            return self.status
        err = self._apply(p, rules)
        for r in p["rules"]:
            rule_states[r["id"]] = {"state": "failed" if err else "applied", "message": err}
        if not err:
            self.applied_hash, self.applied_at = digest, now
        self.status = {"state": "failed" if err else "applied", "message": err, "at": now, "rules": rule_states,
                       "sshGuard": guarded, "hostFirewall": self.host_firewall_on(), "defaultInbound": p["default_inbound"]}
        self.save()
        return self.status

    def host_firewall_on(self):
        """True/False/None: is the OS firewall on (as far as the agent can tell)."""
        try:
            if self.system == "Darwin":
                code, out = self.runner.run(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"])
                return "enabled" in out.lower() or "state = 1" in out.lower()
            if self.system == "Windows":
                code, out = self.runner.run(["netsh", "advfirewall", "show", "allprofiles", "state"])
                states = re.findall(r"State\s+(ON|OFF)", out, re.I)
                return bool(states) and all(s.upper() == "ON" for s in states)
            return bool(self.applied_hash)   # Linux: our nftables/iptables set is the firewall
        except Exception:
            return None

    def _apply(self, p, rules):
        if self.system == "Linux":
            if shutil.which("nft") or os.path.exists("/usr/sbin/nft"):
                code, out = self.runner.run(["nft", "-f", "-"], input=nft_script(p, rules))
                return None if code == 0 else f"nft: {out.strip()[:200]}"
            for cmd in iptables_commands(p, rules):
                code, out = self.runner.run(cmd)
                if cmd[1] == "-C" and code != 0:
                    code, out = self.runner.run([cmd[0], "-I", cmd[2], "1", "-j", cmd[4]])
                if code != 0 and cmd[1] != "-N":
                    return f"{cmd[0]}: {out.strip()[:200]}"
            return None
        if self.system == "Darwin":
            if p["ensure_on"]:
                code, out = self.runner.run(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--setglobalstate", "on"])
                if code != 0:
                    return f"socketfilterfw: {out.strip()[:200]}"
            code, out = self.runner.run(["pfctl", "-a", PF_ANCHOR, "-f", "-"], input=pf_rules(p, rules))
            if code != 0:
                return f"pfctl: {out.strip()[:200]}"
            self.runner.run(["pfctl", "-E"])
            return None
        if self.system == "Windows":
            for cmd in windows_commands(p, rules):
                code, out = self.runner.run(cmd)
                if code != 0 and "delete" not in cmd:
                    return f"netsh: {out.strip()[:200]}"
            return None
        return f"unsupported OS {self.system}"

    def _remove(self):
        if self.system == "Linux":
            if shutil.which("nft") or os.path.exists("/usr/sbin/nft"):
                code, out = self.runner.run(["nft", "-f", "-"], input=f"table inet {NFT_TABLE} {{}}\ndelete table inet {NFT_TABLE}\n")
                return None if code == 0 else f"nft: {out.strip()[:200]}"
            for tool in ("iptables", "ip6tables"):
                for chain, hook in (("FALCONCORE-FW-IN", "INPUT"), ("FALCONCORE-FW-OUT", "OUTPUT")):
                    self.runner.run([tool, "-D", hook, "-j", chain])
                    self.runner.run([tool, "-F", chain])
                    self.runner.run([tool, "-X", chain])
            return None
        if self.system == "Darwin":
            code, out = self.runner.run(["pfctl", "-a", PF_ANCHOR, "-F", "rules"])
            return None if code == 0 else f"pfctl: {out.strip()[:200]}"
        if self.system == "Windows":
            self.runner.run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={WIN_RULE}"])
            return None
        return None

    def report(self):
        s = dict(self.status)
        s["enabled"] = self.policy["enabled"]
        s["defaultInbound"] = self.policy["default_inbound"]
        s["ensureOn"] = self.policy["ensure_on"]
        return s
