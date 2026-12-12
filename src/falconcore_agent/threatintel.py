"""Command-and-control (C2) callback detection with public threat-intelligence blocklists.

The agent downloads a few free, no-key blocklists of botnet C2 servers and known-bad
networks once a day, then:

  * every scan (5 minutes) checks the host's established connections against them, and
  * once a day sweeps the host's network tables: every socket in any state, the ARP /
    neighbor table, the routing table's gateways, the hosts file and (Windows) the DNS
    client cache, so a callback that came and went between scans still shows up if it
    left a trace.

A hit is reported as a critical (C2 list) or high (bad-network list) finding naming the
remote address, which list matched, and the process when known.

Feeds (all free for this use; see each provider's terms):
  feodo     abuse.ch Feodo Tracker: active botnet C2 servers
  et        Proofpoint Emerging Threats: compromised hosts
  spamhaus  Spamhaus DROP: networks run by criminals (CIDR ranges)
Add your own with `threat_intel_feeds` in the agent config: [{"name", "url", "severity"}].
"""

import ipaddress
import json
import os
import platform
import re
import subprocess
import time

from .detection import Finding

FEEDS = [
    {"name": "feodo", "url": "https://feodotracker.abuse.ch/downloads/ipblocklist.txt", "severity": "critical",
     "label": "abuse.ch Feodo Tracker botnet C2"},
    {"name": "et", "url": "https://rules.emergingthreats.net/blockrules/compromised-ips.txt", "severity": "high",
     "label": "Emerging Threats compromised hosts"},
    {"name": "spamhaus", "url": "https://www.spamhaus.org/drop/drop_v4.json", "severity": "high",
     "label": "Spamhaus DROP criminal networks"},
]
SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}
IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})(?:/(\d{1,2}))?\b")


def parse_feed(text):
    """IPs and CIDRs from a plain list, a commented list or Spamhaus' JSON lines."""
    nets = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(("#", ";", "//")):
            continue
        if line.startswith("{"):
            try:
                line = json.loads(line).get("cidr") or ""
            except ValueError:
                continue
        m = IP_RE.search(line)
        if not m:
            continue
        try:
            net = ipaddress.ip_network(m.group(0), strict=False)
        except ValueError:
            continue
        if net.is_private or net.is_loopback or net.is_multicast or net.is_unspecified or net.prefixlen < 8:
            continue  # never let a bad feed line flag the LAN or a /0
        nets.append(net)
    return nets


class Blocklist:
    """IP set + CIDR list with the feed (and severity) that listed each entry."""

    def __init__(self):
        self.ips = {}      # int(ip) -> (feed name, severity)
        self.nets = {}     # prefixlen -> {network int: (feed, severity)}

    def add(self, net, feed, severity):
        if net.prefixlen == 32:
            key = int(net.network_address)
            old = self.ips.get(key)
            if not old or SEVERITY_RANK[severity] > SEVERITY_RANK[old[1]]:
                self.ips[key] = (feed, severity)
        else:
            self.nets.setdefault(net.prefixlen, {})[int(net.network_address)] = (feed, severity)

    def __len__(self):
        return len(self.ips) + sum(len(v) for v in self.nets.values())

    def match(self, ip):
        """(feed, severity, matched entry) or None."""
        try:
            addr = ipaddress.ip_address(ip.split("%")[0])
        except ValueError:
            return None
        if addr.version == 6 and addr.ipv4_mapped:
            addr = addr.ipv4_mapped
        if addr.version != 4 or addr.is_private or addr.is_loopback:
            return None
        n = int(addr)
        hit = self.ips.get(n)
        if hit:
            return hit[0], hit[1], str(addr)
        for plen, table in self.nets.items():
            base = n & ((0xFFFFFFFF << (32 - plen)) & 0xFFFFFFFF)
            hit = table.get(base)
            if hit:
                return hit[0], hit[1], f"{ipaddress.ip_address(base)}/{plen}"
        return None


class ThreatIntel:
    def __init__(self, cache_dir, feeds=None, refresh_hours=24, sweep_hours=24, fetch=None):
        self.cache_dir = cache_dir
        self.feeds = list(FEEDS) + [f for f in (feeds or []) if isinstance(f, dict) and f.get("url") and f.get("name")]
        self.refresh = max(1.0, float(refresh_hours)) * 3600
        self.sweep_interval = max(1.0, float(sweep_hours)) * 3600
        self.state_path = os.path.join(cache_dir, "state.json")
        self.fetch = fetch or _http_get
        self.list = Blocklist()
        self.last_refresh = 0.0
        self.last_sweep = 0.0
        self.feed_status = {}
        try:
            with open(self.state_path) as f:
                d = json.load(f)
            self.last_refresh = float(d.get("last_refresh", 0))
            self.last_sweep = float(d.get("last_sweep", 0))
            self.feed_status = d.get("feeds") or {}
        except (OSError, ValueError):
            pass
        self._load_cached()

    def _save(self):
        os.makedirs(self.cache_dir, exist_ok=True)
        tmp = self.state_path + ".tmp"
        with open(tmp, "w") as f:
            json.dump({"last_refresh": self.last_refresh, "last_sweep": self.last_sweep, "feeds": self.feed_status}, f)
        os.replace(tmp, self.state_path)

    def _feed_path(self, name):
        return os.path.join(self.cache_dir, re.sub(r"[^\w.-]", "_", name) + ".txt")

    def _load_cached(self):
        bl = Blocklist()
        for feed in self.feeds:
            try:
                with open(self._feed_path(feed["name"]), errors="replace") as f:
                    for net in parse_feed(f.read()):
                        bl.add(net, feed["name"], feed.get("severity", "high"))
            except OSError:
                continue
        self.list = bl

    def needs_refresh(self, now=None):
        return (now or time.time()) - self.last_refresh >= self.refresh or not len(self.list)

    def refresh_feeds(self, now=None):
        """Download every feed (keeping the cached copy when a download fails). Returns a run record."""
        started = now or time.time()
        os.makedirs(self.cache_dir, exist_ok=True)
        errors = []
        for feed in self.feeds:
            try:
                text = self.fetch(feed["url"])
                count = len(parse_feed(text))
                if count == 0:
                    raise ValueError("no addresses in response")
                tmp = self._feed_path(feed["name"]) + ".tmp"
                with open(tmp, "w") as f:
                    f.write(text)
                os.replace(tmp, self._feed_path(feed["name"]))
                self.feed_status[feed["name"]] = {"updated": started, "entries": count, "error": None}
            except Exception as e:  # network errors, HTTP errors, empty feeds
                st = self.feed_status.setdefault(feed["name"], {})
                st["error"] = str(e)[:200]
                errors.append(f"{feed['name']}: {str(e)[:120]}")
        self.last_refresh = started
        self._load_cached()
        self._save()
        return {"kind": "threat_intel_update", "trigger": "scheduled", "startedAt": started, "finishedAt": time.time(),
                "engine": "blocklists", "scanned": len(self.list), "detections": 0,
                "error": "; ".join(errors)[:300] or None,
                "details": {"feeds": {k: {"entries": v.get("entries"), "error": v.get("error")}
                                      for k, v in self.feed_status.items()}}}

    # ------------------------------------------------------------------ matching
    def check_addresses(self, observations, source):
        """observations: iterable of dicts with "ip" and optional "port", "pid", "process", "where".
        Returns Findings, one per (remote ip, process)."""
        findings, seen = [], set()
        for o in observations:
            hit = self.list.match(str(o.get("ip") or ""))
            if not hit:
                continue
            feed, severity, entry = hit
            label = next((f.get("label") or f["name"] for f in self.feeds if f["name"] == feed), feed)
            proc = o.get("process")
            key = f"intel.c2:{o['ip']}:{proc or ''}"
            if key in seen:
                continue
            seen.add(key)
            who = f" by {proc}" + (f" (pid {o['pid']})" if o.get("pid") else "") if proc else ""
            port = f":{o['port']}" if o.get("port") else ""
            findings.append(Finding(
                kind="network", rule="intel.c2_callback", severity=severity,
                title=f"Connection to blocklisted address {o['ip']}{port}{who} ({label})",
                key=key,
                details={"remote_addr": o["ip"], "remote_port": o.get("port"), "pid": o.get("pid"),
                         "process": proc, "feed": feed, "feed_label": label, "matched": entry,
                         "source": source, "where": o.get("where"), "state": o.get("state"),
                         "category": "threat_intel"}))
        return findings

    def sweep_due(self, now=None):
        return (now or time.time()) - self.last_sweep >= self.sweep_interval

    def mark_swept(self, now=None):
        self.last_sweep = now or time.time()
        self._save()


def _http_get(url, timeout=60):
    import requests
    r = requests.get(url, timeout=timeout, headers={"User-Agent": "falconcore-agent"})
    r.raise_for_status()
    return r.text


# --------------------------------------------------------------------------- host network tables

def connection_observations(psutil, all_states=False):
    """Remote addresses of the host's sockets (established only unless all_states)."""
    out = []
    try:
        conns = [(c, c.pid) for c in psutil.net_connections(kind="inet")]
    except Exception:  # macOS without root: only our own processes
        conns = []
        for proc in psutil.process_iter(["pid"]):
            try:
                getter = getattr(proc, "net_connections", None) or proc.connections
                conns += [(c, proc.pid) for c in getter(kind="inet")]
            except Exception:
                continue
    names = {}
    for c, pid in conns:
        if not c.raddr or (not all_states and c.status != psutil.CONN_ESTABLISHED):
            continue
        if pid and pid not in names:
            try:
                names[pid] = psutil.Process(pid).name()
            except Exception:
                names[pid] = None
        out.append({"ip": c.raddr.ip, "port": c.raddr.port, "pid": pid, "process": names.get(pid),
                    "state": c.status, "where": "socket"})
    return out


def _run(cmd, timeout=20):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, errors="replace",
                           stdin=subprocess.DEVNULL)
        return p.stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def parse_ips(text, where):
    return [{"ip": m.group(1), "where": where} for m in IP_RE.finditer(text) if not m.group(2)]


def parse_windows_dnscache(text):
    """`ipconfig /displaydns` -> [{"ip", "domain", "where"}]."""
    out, name = [], None
    for line in text.splitlines():
        line = line.strip()
        m = re.match(r"Record Name[ .]*: (.+)$", line)
        if m:
            name = m.group(1).strip()
            continue
        m = re.match(r"A \(Host\) Record[ .]*: (\d{1,3}(?:\.\d{1,3}){3})$", line)
        if m:
            out.append({"ip": m.group(1), "domain": name, "where": "dns-cache", "process": f"DNS: {name}"})
    return out


def network_table_observations(psutil, system=None):
    """Everything the daily sweep looks at."""
    system = system or platform.system()
    obs = connection_observations(psutil, all_states=True)
    if system == "Linux":
        obs += parse_ips(_run(["ip", "neigh"]), "arp")
        obs += parse_ips(_run(["ip", "route"]), "route")
    elif system == "Darwin":
        obs += parse_ips(_run(["arp", "-an"]), "arp")
        obs += parse_ips(_run(["netstat", "-rn", "-f", "inet"]), "route")
    elif system == "Windows":
        obs += parse_ips(_run(["arp", "-a"]), "arp")
        obs += parse_ips(_run(["route", "print", "-4"]), "route")
        obs += parse_windows_dnscache(_run(["ipconfig", "/displaydns"], timeout=40))
    hosts = r"C:\Windows\System32\drivers\etc\hosts" if system == "Windows" else "/etc/hosts"
    try:
        with open(hosts, errors="replace") as f:
            obs += parse_ips("\n".join(l for l in f if not l.lstrip().startswith("#")), "hosts-file")
    except OSError:
        pass
    return obs
