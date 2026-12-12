"""Coordinates the 2.6 protection engines and reports them to the dashboard.

  on-write watcher (own thread, every minute)  new/changed files in the watched folders ->
      ransomware burst check, ClamAV (immediately with clamd, else every 5 minutes),
      reputation + ML scoring of executables, scripts, installers and macro documents
  every scan (5 min)       behavior scoring of processes (Linux/Windows; macOS has its own engine),
                           live C2 check of established connections, auth-log analysis,
                           console sinkhole rules
  hourly                   file integrity monitoring, scheduled ClamAV scan, signature update check
  daily                    threat-intel feed refresh and network-table sweep
  every 12 hours           rootkit checks
  weekly                   full ClamAV scan of the home folder (own thread)

Findings go through the agent's normal de-duplication and POST /api/agent/logs. Each
engine run is also sent as a scan record (POST /api/agent/scans) so the dashboard can show
what ran, when, how much it covered and what it found, even when it found nothing.
"""

import json
import os
import platform
import threading
import time

import requests

from . import behavior as behavior_mod
from . import ml as ml_mod
from . import rootcheck as rootcheck_mod
from .av import AVScanner, SignatureManager, detection_findings, run_record
from .fim import IntegrityMonitor, default_paths as fim_default_paths
from .firewall import Firewall
from .logwatch import LogWatcher
from .reputation import Reputation, is_candidate
from .response import Sinkhole
from .threatintel import ThreatIntel, connection_observations, network_table_observations


class Protection:
    def __init__(self, agent, state_dir, config):
        self.agent = agent
        self.cfg = config
        self.system = platform.system()
        self.lock = threading.RLock()
        self.state_dir = state_dir
        self.local_cfg = dict(config)
        self.console_path = os.path.join(state_dir, "console-settings.json")
        self.console = {"frameworks": [], "settings": {}, "firewall": None, "received": None}
        try:
            with open(self.console_path) as f:
                self.console.update(json.load(f))
        except (OSError, ValueError):
            pass
        self.firewall = Firewall(os.path.join(state_dir, "firewall.json"))
        if self.console.get("firewall") is not None:
            self.firewall.set_policy(self.console["firewall"])
        self._build(self.effective_config())
        self.pending_path = os.path.join(state_dir, "pending-scans.json")
        self.timers = {}
        self.timers_path = os.path.join(state_dir, "protection-timers.json")
        try:
            with open(self.timers_path) as f:
                self.timers = json.load(f)
        except (OSError, ValueError):
            pass
        self.onwrite_since = time.time() - 120
        self.onwrite_pending = []
        self.last_av_batch = 0.0
        self.running = False
        self.full_scan_thread = None
        self.last_runs = {}   # kind -> record, for status/UI

    # ------------------------------------------------------------------ console-managed settings
    # Keys the console may set (compliance modules switch engines on and tighten intervals).
    CONSOLE_KEYS = {
        "av_enabled": bool, "av_update_hours": float, "av_full_scan_days": float, "av_interval_minutes": int,
        "fim_enabled": bool, "fim_interval_hours": float, "fim_extra_paths": list,
        "logwatch_enabled": bool, "logwatch_interval_minutes": int, "rootcheck_enabled": bool,
        "rootcheck_interval_hours": float, "threat_intel_enabled": bool, "behavior_enabled": bool,
        "ransomware_enabled": bool, "reputation_enabled": bool, "ml_enabled": bool, "sinkhole_enabled": bool,
    }

    def interval_defaults(self):
        return {"av_update_hours": 6, "av_interval_minutes": 60, "av_full_scan_days": 7, "fim_interval_hours": 1,
                "logwatch_interval_minutes": 30 if self.system == "Darwin" else 5, "rootcheck_interval_hours": 12}

    def effective_config(self):
        """Local config tightened by the console: modules only switch engines on and only shorten intervals."""
        cfg = dict(self.local_cfg)
        if not cfg.get("console_managed", True):
            return cfg
        defaults = self.interval_defaults()
        for k, v in (self.console.get("settings") or {}).items():
            if isinstance(v, bool):
                if v:
                    cfg[k] = True
            elif k in defaults and isinstance(v, (int, float)):
                mine = cfg.get(k, defaults[k])
                try:
                    cfg[k] = min(float(mine), float(v)) if float(mine) > 0 else float(v)
                except (TypeError, ValueError):
                    cfg[k] = v
                if k.endswith("_minutes"):
                    cfg[k] = int(cfg[k])
            elif k == "fim_extra_paths" and isinstance(v, list):
                cfg[k] = list(dict.fromkeys(list(cfg.get(k) or []) + v))
        return cfg

    def _build(self, cfg):
        self.cfg = cfg
        g = cfg.get
        state_dir = self.state_dir
        self.av_enabled = g("av_enabled", True)
        self.av_action = g("av_action", "report")
        self.onwrite_interval = int(g("av_onwrite_seconds", 60))
        self.onwrite_noclamd = int(g("av_onwrite_noclamd_seconds", 300))
        self.av_interval = int(g("av_interval_minutes", 60)) * 60
        self.full_interval = float(g("av_full_scan_days", 7)) * 86400
        self.signatures = SignatureManager(os.path.join(state_dir, "clamav-db"),
                                           interval_hours=g("av_update_hours", 6),
                                           enabled=g("av_own_signatures", True))
        self.av = AVScanner(os.path.join(state_dir, "av-state.json"),
                            g("av_paths") or ["~/Downloads", "~/Desktop", "~/Documents"],
                            max_files=int(g("av_max_files", 5000)), max_file_mb=int(g("av_max_file_mb", 100)),
                            full_roots=g("av_full_paths") or ["~"], signatures=self.signatures)
        self.intel = ThreatIntel(os.path.join(state_dir, "threat-intel"), feeds=g("threat_intel_feeds"),
                                 refresh_hours=g("threat_intel_refresh_hours", 24),
                                 sweep_hours=g("threat_intel_sweep_hours", 24)) if g("threat_intel_enabled", True) else None
        fim_paths = list(g("fim_paths") or fim_default_paths()) + [x for x in (g("fim_extra_paths") or []) if isinstance(x, str)]
        self.fim = IntegrityMonitor(os.path.join(state_dir, "fim-baseline.json"), paths=fim_paths,
                                    interval_hours=g("fim_interval_hours", 1),
                                    extra_ignore=g("fim_ignore") or ()) if g("fim_enabled", True) else None
        self.logs = LogWatcher(os.path.join(state_dir, "logwatch.json"),
                               threshold=int(g("ssh_bruteforce_threshold", 10))) if g("logwatch_enabled", True) else None
        # `log show` on macOS costs ~10 s of CPU per run, so check less often there
        self.log_interval = int(g("logwatch_interval_minutes", 30 if self.system == "Darwin" else 5)) * 60
        self.rootcheck_enabled = g("rootcheck_enabled", True)
        self.rootcheck_interval = float(g("rootcheck_interval_hours", 12)) * 3600
        self.behavior_enabled = g("behavior_enabled", True) and self.system != "Darwin"
        self.ransomware = behavior_mod.RansomwareWatch() if g("ransomware_enabled", True) else None
        self.ransomware_action = g("ransomware_action", "report")  # report | suspend
        self.reputation = Reputation(os.path.join(state_dir, "reputation-cache.json"), vt_key=g("virustotal_api_key"),
                                     abusech_key=g("abusech_auth_key"),
                                     circl=g("circl_lookup", True), server=g("reputation_server"),
                                     server_token=lambda: getattr(self.agent, "api_key", None)) \
            if g("reputation_enabled", True) else None
        self.ml_enabled = g("ml_enabled", True)
        self.sinkhole = Sinkhole(os.path.join(state_dir, "sinkhole.json")) if g("sinkhole_enabled", True) else None
        ar = g("active_response") or {}
        self.ar_enabled = bool(ar.get("enabled", False))
        self.ar_minutes = int(ar.get("block_minutes", 60))
        if getattr(self, "agent", None) is not None:
            self.agent.av = self.av

    def apply_console(self, resp, now=None):
        """Apply {frameworks, settings, firewall} from POST /api/agent/settings. Returns True if engines changed."""
        if not isinstance(resp, dict):
            return False
        clean = {}
        for k, v in (resp.get("settings") or {}).items():
            t = self.CONSOLE_KEYS.get(k)
            if t is None or v is None:
                continue
            try:
                if t is list:
                    clean[k] = [str(x)[:300] for x in v][:50] if isinstance(v, list) else []
                elif t is bool:
                    clean[k] = bool(v)
                else:
                    clean[k] = t(v)
            except (TypeError, ValueError):
                continue
        frameworks = [str(x)[:40] for x in (resp.get("frameworks") or [])][:10]
        changed = clean != (self.console.get("settings") or {})
        self.console.update({"frameworks": frameworks, "settings": clean, "firewall": resp.get("firewall"),
                             "received": now or time.time()})
        tmp = self.console_path + ".tmp"
        try:
            with open(tmp, "w") as f:
                json.dump(self.console, f)
            os.replace(tmp, self.console_path)
        except OSError:
            pass
        self.firewall.set_policy(resp.get("firewall"))
        if changed:
            with self.lock:
                self._build(self.effective_config())
            print(f"🧩 Console settings applied ({', '.join(frameworks) or 'no compliance modules'})")
        return changed

    def sync_console(self, now=None, apply_firewall=True, force=False):
        """Fetch compliance-module settings and the firewall policy; report firewall status."""
        resp = self._post("/api/agent/settings", {"agent_id": self.agent.agent_id, "firewall": self.firewall.report(),
                                                  "frameworks": self.console.get("frameworks") or []}, want_json=True)
        reached = isinstance(resp, dict)
        if reached:
            self.apply_console(resp, now)
        if apply_firewall:
            before = self.firewall.status.get("state")
            st = self.firewall.apply(force=force, now=now)
            if st.get("state") != before:
                print(f"🧱 Firewall: {st['state']}" + (f" ({st['message']})" if st.get("message") else ""))
                self._post("/api/agent/settings", {"agent_id": self.agent.agent_id, "firewall": self.firewall.report(),
                                                   "frameworks": self.console.get("frameworks") or []}, want_json=True)
        return reached

    def _tick_console(self, now):
        if not self._due("console", 15 * 60, now):
            return
        self._mark("console", now)
        self.sync_console(now)

    # ------------------------------------------------------------------ helpers
    def _due(self, name, interval, now):
        return now - float(self.timers.get(name, 0)) >= interval

    def _mark(self, name, now):
        self.timers[name] = now
        tmp = self.timers_path + ".tmp"
        try:
            with open(tmp, "w") as f:
                json.dump(self.timers, f)
            os.replace(tmp, self.timers_path)
        except OSError:
            pass

    def report(self, findings):
        """De-duplicate and send findings like the main scan does."""
        if not findings:
            return
        with self.lock:
            from .detection import Finding  # noqa: F401  (type only)
            kept = [f for f in findings if not self.agent.is_ignored(f)]
            new = self.agent.state.filter_new(kept)
            for f in new:
                print(f"   🚩 [{f.severity.upper()}] {f.title}")
                self.agent._record_scan_log(f, True)
            if new and not self.agent.submit_scan_results({'new_findings': new}):
                for f in new:
                    self.agent.state.seen.pop(f.key, None)
            self.agent.state.save()

    def record(self, rec):
        """Send a scan-run record (queued on disk while offline)."""
        rec = run_record(rec)
        self.last_runs[rec.get("kind")] = rec
        with self.lock:
            pending = self._load_pending() + [rec]
            pending = pending[-300:]
            if self._post("/api/agent/scans", {"agent_id": self.agent.agent_id, "scans": pending}):
                pending = []
            self._save_pending(pending)

    def _load_pending(self):
        try:
            with open(self.pending_path) as f:
                return json.load(f)
        except (OSError, ValueError):
            return []

    def _save_pending(self, items):
        tmp = self.pending_path + ".tmp"
        try:
            with open(tmp, "w") as f:
                json.dump(items, f)
            os.replace(tmp, self.pending_path)
        except OSError:
            pass

    def _post(self, path, body, want_json=False):
        if not self.agent.api_key:
            return None
        try:
            r = requests.post(f"{self.agent.server_url}{path}", json=body,
                              headers={"x-agent-api-key": self.agent.api_key}, timeout=30)
            if r.status_code == 200:
                return r.json() if want_json else True
            if r.status_code == 404:
                return None  # server without this feature yet
        except Exception:
            pass
        return None

    # ------------------------------------------------------------------ main-loop work
    def scan_live(self):
        """Called from the agent's 5-minute scan: behavior + live C2 check. Returns Findings."""
        findings = []
        import psutil
        if self.behavior_enabled:
            findings += behavior_mod.scan(psutil, self.system)
        if self.intel and len(self.intel.list):
            findings += self.intel.check_addresses(connection_observations(psutil), "live")
        return findings

    def tick(self, now=None):
        """Called from the agent's monitor loop after each scan. Each step is isolated."""
        now = now or time.time()
        for name, fn in (("console", self._tick_console), ("sinkhole", self._tick_sinkhole), ("logs", self._tick_logs), ("intel", self._tick_intel),
                         ("fim", self._tick_fim), ("rootcheck", self._tick_rootcheck), ("av", self._tick_av)):
            try:
                fn(now)
            except Exception as e:
                print(f"⚠️  {name} failed: {e}")

    def _tick_sinkhole(self, now):
        self.sync_sinkhole()

    def sync_sinkhole(self, apply=True, force=False):
        """Pull console rules and report per-rule status. Returns False when the server was unreachable."""
        if not self.sinkhole:
            return False
        resp = self._post("/api/agent/sinkhole", {"agent_id": self.agent.agent_id, "status": self.sinkhole.report()},
                          want_json=True)
        reached = isinstance(resp, dict) and isinstance(resp.get("rules"), list)
        if reached:
            self.sinkhole.set_console_rules(resp["rules"])
        if not apply:
            return reached
        before = dict(self.sinkhole.status)
        self.sinkhole.apply(force=force)
        if self.sinkhole.status != before:  # report the new states now rather than on the next tick
            self._post("/api/agent/sinkhole", {"agent_id": self.agent.agent_id, "status": self.sinkhole.report()},
                       want_json=True)
        if self.sinkhole.status != before:
            for rid, st in self.sinkhole.status.items():
                if before.get(rid, {}).get("state") != st.get("state"):
                    print(f"🕳️  Sinkhole {rid}: {st['state']}" + (f" ({st['message']})" if st.get("message") else ""))
        return reached

    def _tick_logs(self, now):
        if not self.logs or not self._due("logs", self.log_interval, now):
            return
        findings, offenders, rec = self.logs.run(now)
        self._mark("logs", now)
        self.report(findings)
        self.record(rec)
        if offenders and self.ar_enabled and self.sinkhole:
            for ip in offenders:
                r = self.sinkhole.add_local_block(ip, self.ar_minutes, "ssh brute force")
                if r:
                    from .detection import Finding
                    self.report([Finding("network", "response.blocked", "medium",
                                         f"Active response: blocked {ip} for {self.ar_minutes} minutes (SSH brute force)",
                                         f"response.blocked:{ip}:{int(now // 3600)}",
                                         {"category": "response", "remote_addr": ip, "minutes": self.ar_minutes})])
            self.sinkhole.apply(force=True)

    def _tick_intel(self, now):
        if not self.intel:
            return
        if self.intel.needs_refresh(now):
            self.record(self.intel.refresh_feeds(now))
        if len(self.intel.list) and self.intel.sweep_due(now):
            import psutil
            started = time.time()
            obs = network_table_observations(psutil, self.system)
            findings = self.intel.check_addresses(obs, "daily-sweep")
            self.intel.mark_swept(now)
            self.report(findings)
            self.record({"kind": "network_sweep", "trigger": "scheduled", "startedAt": started, "finishedAt": time.time(),
                         "engine": "blocklists", "scanned": len(obs), "detections": len(findings), "error": None,
                         "details": {"blocklistEntries": len(self.intel.list),
                                     "sources": sorted({o.get('where') for o in obs if o.get('where')})}})

    def _tick_fim(self, now):
        if not self.fim or not self.fim.due(now):
            return
        findings, rec = self.fim.run(now)
        self.report(findings)
        self.record(rec)

    def _tick_rootcheck(self, now):
        if not self.rootcheck_enabled or not self._due("rootcheck", self.rootcheck_interval, now):
            return
        findings, rec = rootcheck_mod.run_all(self.system)
        self._mark("rootcheck", now)
        self.report(findings)
        self.record(rec)

    def _tick_av(self, now):
        if not self.av_enabled:
            return
        if self.signatures.needs_update(now=now):
            rec = self.signatures.update(now)
            print(f"🦠 ClamAV signatures: {'updated' if not rec.get('error') else rec['error']}")
            self.record(rec)
        if now - self.av.last_scan >= self.av_interval:
            self.run_av(trigger="scheduled")
        if self.full_interval > 0 and now - self.av.last_full_scan >= self.full_interval \
                and not (self.full_scan_thread and self.full_scan_thread.is_alive()):
            self.full_scan_thread = threading.Thread(target=self.run_av, kwargs={"full": True, "trigger": "weekly"},
                                                     daemon=True, name="falconcore-full-scan")
            self.full_scan_thread.start()

    # ------------------------------------------------------------------ antivirus
    def run_av(self, full=False, paths=None, trigger=None):
        rec = self.av.scan(paths=paths, full=full, trigger=trigger)
        self.handle_av_result(rec)
        if not (paths and trigger == "on-write" and not rec["detections"] and not rec.get("error")):
            self.record(dict(rec))
        return rec

    def handle_av_result(self, rec):
        if rec.get("error") and rec.get("engine"):
            print(f"⚠️  ClamAV: {rec['error']}")
        hits = rec.get("detections") or []
        if hits:
            findings = detection_findings(hits, rec.get("engine"), rec.get("trigger"))
            for f in findings:
                if self.av_action == "quarantine" and os.path.exists(f.details["path"]):
                    ok, msg = self.agent.quarantine_file(f.details["path"], {"rule": f.rule, "signature": f.details["signature"],
                                                                             "severity": f.severity})
                    f.details["action"] = "quarantined" if ok else f"quarantine failed: {msg}"
                else:
                    f.details["action"] = "reported"
            self.report(findings)
        if rec.get("engine") and rec.get("kind") != "custom":
            print(f"🦠 ClamAV {rec['kind']} scan: {rec['scanned']} file(s), {len(hits)} detection(s)")

    # ------------------------------------------------------------------ on-write watcher
    def start(self):
        self.running = True
        threading.Thread(target=self._watch_loop, daemon=True, name="falconcore-onwrite").start()

    def stop(self):
        self.running = False

    def _watch_loop(self):
        while self.running:
            try:
                self.watch_once()
            except Exception as e:
                print(f"⚠️  on-write watcher: {e}")
            time.sleep(self.onwrite_interval)

    def watch_once(self, now=None):
        now = now or time.time()
        since, self.onwrite_since = self.onwrite_since, now
        changed = self.av.changed_files(since - 2)
        if not changed:
            return []
        import psutil
        findings = []
        if self.ransomware:
            f = self.ransomware.observe(changed, now, psutil)
            if f:
                if self.ransomware_action == "suspend":
                    pids = [w["pid"] for w in f.details.get("top_writers") or []]
                    f.details["suspended"] = behavior_mod.suspend_pids(psutil, pids, protect={os.getpid()})
                findings.append(f)
        # ClamAV: right away with clamd, otherwise batched (clamscan reloads its database each run)
        if self.av_enabled:
            self.onwrite_pending += changed
            if self.av.clamd_available() or now - self.last_av_batch >= self.onwrite_noclamd:
                batch = list(dict.fromkeys(self.onwrite_pending))[:2000]
                self.onwrite_pending, self.last_av_batch = [], now
                existing = [p for p in batch if os.path.exists(p)]
                if existing:
                    self.run_av(paths=existing, trigger="on-write")
        # reputation + ML for risky file types
        if self.reputation or self.ml_enabled:
            mdl = ml_mod.model() if self.ml_enabled else None
            thr = float(self.cfg.get("ml_threshold") or (mdl.threshold if mdl else 0.5))
            for p in [c for c in changed if is_candidate(c)][:25]:
                prob = ml_mod.score_file(p, mdl) if mdl else None
                if self.reputation:
                    f, info = self.reputation.assess(p, ml_prob=prob, ml_threshold=thr)
                else:
                    from .reputation import Reputation as _R
                    f, info = _R(os.devnull, circl=False).assess(p, ml_prob=prob, ml_threshold=thr, lookup=False)
                if f:
                    findings.append(f)
            if self.reputation:
                self.reputation.save()
        self.report(findings)
        return findings

    # ------------------------------------------------------------------ status
    def status(self):
        st = {
            "clamav": {"lastScan": self.av.last_result, "lastFullScan": self.av.last_full_scan or None,
                       "ownSignatures": self.signatures.own_db_ready(), "ownSignatureVersion": self.signatures.version,
                       "signatureUpdateError": self.signatures.last_error, "onWriteSeconds": self.onwrite_interval},
            "threatIntel": {"entries": len(self.intel.list) if self.intel else 0,
                            "lastRefresh": self.intel.last_refresh if self.intel else None,
                            "lastSweep": self.intel.last_sweep if self.intel else None},
            "fim": {"enabled": bool(self.fim), "files": len(self.fim.baseline or {}) if self.fim else 0,
                    "lastRun": self.fim.last_run if self.fim else None},
            "logAnalysis": {"enabled": bool(self.logs), "source": self.logs.source if self.logs else None},
            "rootcheck": {"enabled": self.rootcheck_enabled, "lastRun": self.timers.get("rootcheck")},
            "behavior": {"enabled": self.behavior_enabled or self.system == "Darwin", "ransomware": bool(self.ransomware),
                         "ransomwareAction": self.ransomware_action},
            "reputation": {"virustotal": bool(self.reputation and self.reputation.vt_key),
                           "malwarebazaar": bool(self.reputation and self.reputation.abusech_key),
                           "circl": bool(self.reputation and self.reputation.circl)},
            "ml": {"enabled": self.ml_enabled, "model": (ml_mod.model().meta if ml_mod.model() else None)},
            "sinkhole": {"rules": len(self.sinkhole.active_rules()) if self.sinkhole else 0,
                         "privileged": None},
            "activeResponse": {"enabled": self.ar_enabled, "blockMinutes": self.ar_minutes},
            "frameworks": self.console.get("frameworks") or [],
            "consoleSettings": self.console.get("settings") or {},
            "firewall": self.firewall.report(),
        }
        return st
