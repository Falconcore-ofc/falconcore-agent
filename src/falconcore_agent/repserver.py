"""Shared hash-reputation service: `falconcore-agent reputation-server`.

Agents send it a SHA-256 (never a file). It looks the hash up once in MalwareBazaar, CIRCL hashlookup
and, when a key is set, VirusTotal, and caches the answer in SQLite for every agent, so each API key's
quota is spent once per file instead of once per device.

    POST /v1/hash   {"sha256": "<64 hex>"}   header x-agent-api-key: <agent key>
    GET  /healthz

Agents authenticate with their falconcore.io agent key, checked read-only against the console's
/api/agent/verify (results cached; only a hash of the key is kept). Each agent is rate-limited.

Keys come from the environment (or --env-file): ABUSECH_AUTH_KEY, VIRUSTOTAL_API_KEY. Cache TTLs:
malicious and known-good 30 days, not found 24 hours (new samples get uploaded later).
The cache stores hashes and verdicts only, never which agent asked.
"""

import argparse
import hashlib
import json
import os
import re
import sqlite3
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .reputation import query_sources, verdict

HEX64 = re.compile(r"^[0-9a-f]{64}$")
TTL_KNOWN = 30 * 86400
TTL_UNKNOWN = 86400
AUTH_OK_TTL = 3600
AUTH_BAD_TTL = 600


def ttl_for(res):
    return TTL_UNKNOWN if verdict(res) == "unknown" else TTL_KNOWN


class Limiter:
    """Sliding-window limits: [(window_seconds, max_calls), ...]."""

    def __init__(self, limits):
        self.limits = limits
        self.calls = []

    def allow(self, now):
        horizon = max(w for w, _ in self.limits)
        self.calls = [t for t in self.calls if now - t < horizon]
        if all(sum(1 for t in self.calls if now - t < w) < n for w, n in self.limits):
            self.calls.append(now)
            return True
        return False

    def wait(self, now):
        """Seconds until a call would be allowed (0 if now)."""
        need = 0.0
        for w, n in self.limits:
            inside = sorted(t for t in self.calls if now - t < w)
            if len(inside) >= n:
                need = max(need, inside[len(inside) - n] + w - now)
        return need


class Service:
    def __init__(self, db_path, console_url, abusech_key=None, vt_key=None, circl=True, session=None,
                 static_tokens=(), per_agent_hour=300, per_agent_day=3000, vt_per_min=4, vt_per_day=480):
        self.db_path = db_path
        self.console_url = (console_url or "").rstrip("/")
        self.abusech_key, self.vt_key, self.circl = abusech_key, vt_key, circl
        self.static = {hashlib.sha256(t.encode()).hexdigest() for t in static_tokens if t}
        self.per_agent = (per_agent_hour, per_agent_day)
        self._session = session
        self._auth = {}      # sha256(key) -> (ok, expires)
        self._agents = {}    # sha256(key) -> Limiter
        self._lock = threading.Lock()          # auth/limit bookkeeping
        self._upstream = threading.Lock()      # one upstream lookup at a time (throttling, no duplicate calls)
        self.mb_limit = Limiter([(1, 1), (60, 30)])
        self.vt_limit = Limiter([(60, vt_per_min), (86400, vt_per_day)])
        self.stats = {"requests": 0, "cache_hits": 0, "upstream": 0, "denied": 0, "limited": 0}
        d = os.path.dirname(db_path)
        if d:
            os.makedirs(d, exist_ok=True)
        with self._db() as c:
            c.execute("create table if not exists rep (sha256 text primary key, result text not null, "
                      "verdict text not null, at real not null)")

    def _db(self):
        c = sqlite3.connect(self.db_path, timeout=30)
        c.execute("pragma journal_mode=wal")
        return c

    def session(self):
        if self._session is None:
            import requests
            self._session = requests.Session()
            self._session.headers["User-Agent"] = "falconcore-reputation-server"
        return self._session

    def sources(self):
        return [s for s, on in (("mb", self.abusech_key), ("circl", self.circl), ("vt", self.vt_key)) if on]

    # ------------------------------------------------------------------ auth
    def authorize(self, key, now=None):
        """True when the agent key is valid and within its rate limit; else 'denied' or 'limited'."""
        now = now or time.time()
        if not key or len(key) > 200:
            return "denied"
        kh = hashlib.sha256(key.encode()).hexdigest()
        with self._lock:
            hit = self._auth.get(kh)
        if kh in self.static:
            ok = True
        elif hit and hit[1] > now:
            ok = hit[0]
        else:
            ok = self._verify(key)
            if ok is None:   # console unreachable: keep trusting a key we already knew was good
                ok = bool(hit and hit[0])
                exp = now + 300
            else:
                exp = now + (AUTH_OK_TTL if ok else AUTH_BAD_TTL)
            with self._lock:
                self._auth[kh] = (ok, exp)
                if len(self._auth) > 50000:
                    self._auth = {k: v for k, v in self._auth.items() if v[1] > now}
        if not ok:
            return "denied"
        with self._lock:
            lim = self._agents.setdefault(kh, Limiter([(3600, self.per_agent[0]), (86400, self.per_agent[1])]))
            return True if lim.allow(now) else "limited"

    def _verify(self, key):
        if not self.console_url:
            return False
        try:
            r = self.session().post(f"{self.console_url}/api/agent/verify", headers={"x-agent-api-key": key},
                                    json={}, timeout=15)
            if r.status_code == 200:
                return bool(r.json().get("ok"))
            if r.status_code in (401, 403, 404):
                return False
        except Exception:
            pass
        return None

    # ------------------------------------------------------------------ lookups
    def cached(self, digest, now):
        with self._db() as c:
            row = c.execute("select result, at from rep where sha256 = ?", (digest,)).fetchone()
        if not row:
            return None
        res = json.loads(row[0])
        return res if now - row[1] < ttl_for(res) else None

    def lookup(self, digest, now=None):
        now = now or time.time()
        res = self.cached(digest, now)
        if res is not None:
            self.stats["cache_hits"] += 1
            return res, True
        with self._upstream:
            res = self.cached(digest, now)   # another request may have just looked it up
            if res is not None:
                self.stats["cache_hits"] += 1
                return res, True
            time.sleep(self.mb_limit.wait(time.time()))
            self.mb_limit.allow(time.time())
            vt = self.vt_key if self.vt_key and self.vt_limit.allow(time.time()) else None
            res = query_sources(self.session(), digest, now, vt_key=vt,
                                abusech_key=self.abusech_key, circl=self.circl)
            self.stats["upstream"] += 1
            answered = any(res.get(k) is not None for k in ("mb", "circl", "vt"))
            if answered:   # don't cache an outage
                with self._db() as c:
                    c.execute("insert or replace into rep values (?, ?, ?, ?)",
                              (digest, json.dumps(res), verdict(res), res["at"]))
            return res, False

    def handle(self, key, body, now=None):
        """(status, payload) for one POST /v1/hash."""
        self.stats["requests"] += 1
        auth = self.authorize(key, now)
        if auth == "denied":
            self.stats["denied"] += 1
            return 401, {"error": "invalid agent key"}
        if auth == "limited":
            self.stats["limited"] += 1
            return 429, {"error": "rate limited"}
        digest = str((body or {}).get("sha256") or "").strip().lower()
        if not HEX64.match(digest):
            return 400, {"error": "sha256 must be 64 hex characters"}
        res, hit = self.lookup(digest, now)
        return 200, {"sha256": digest, "verdict": verdict(res), "mb": res.get("mb"), "circl": res.get("circl"),
                     "vt": res.get("vt"), "at": res.get("at"), "cached": hit, "sources": self.sources()}


def make_handler(svc):
    class Handler(BaseHTTPRequestHandler):
        server_version = "falconcore-reputation"
        sys_version = ""

        def _send(self, status, payload):
            data = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if self.path == "/healthz":
                return self._send(200, {"ok": True, "sources": svc.sources(), **svc.stats})
            self._send(404, {"error": "not found"})

        def do_POST(self):
            if self.path != "/v1/hash":
                return self._send(404, {"error": "not found"})
            try:
                n = int(self.headers.get("Content-Length") or 0)
                if n > 2048:
                    return self._send(413, {"error": "too large"})
                body = json.loads(self.rfile.read(n) or b"{}")
            except (ValueError, OSError):
                return self._send(400, {"error": "invalid JSON"})
            status, payload = svc.handle(self.headers.get("x-agent-api-key"), body if isinstance(body, dict) else {})
            self._send(status, payload)

        def log_message(self, fmt, *args):   # no hashes or keys in logs
            pass

    return Handler


def load_env_file(path):
    out = {}
    try:
        with open(path) as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    out[k.strip()] = v.strip().strip('"').strip("'")
    except OSError:
        pass
    return out


def main(argv=None):
    p = argparse.ArgumentParser(prog="falconcore-agent reputation-server",
                                description="Shared, cached hash-reputation lookups for FalconCore agents.")
    p.add_argument("--listen", default="127.0.0.1:8787", help="host:port (default 127.0.0.1:8787)")
    p.add_argument("--db", default=os.path.expanduser("~/.local/share/falconcore-reputation/cache.db"))
    p.add_argument("--console", default="https://falconcore.io", help="console that verifies agent keys")
    p.add_argument("--env-file", help="file with ABUSECH_AUTH_KEY= / VIRUSTOTAL_API_KEY= lines")
    p.add_argument("--no-circl", action="store_true")
    a = p.parse_args(argv)
    env = dict(os.environ)
    if a.env_file:
        env.update(load_env_file(a.env_file))
    tokens = [t for t in (env.get("FALCONCORE_REPUTATION_TOKENS") or "").split(",") if t.strip()]
    svc = Service(a.db, a.console, abusech_key=env.get("ABUSECH_AUTH_KEY"), vt_key=env.get("VIRUSTOTAL_API_KEY"),
                  circl=not a.no_circl, static_tokens=[t.strip() for t in tokens])
    host, port = a.listen.rsplit(":", 1)
    srv = ThreadingHTTPServer((host, int(port)), make_handler(svc))
    print(f"reputation server on {a.listen}, sources {', '.join(svc.sources()) or 'none'}, cache {a.db}", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
