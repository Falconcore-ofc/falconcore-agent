#!/usr/bin/env python3
"""
FalconCore Security Agent

Endpoint agent for macOS, Windows and Linux: flags crypto-miners, keyloggers,
backdoor/C2 connections and risky downloads, enforces file-hash DLP rules, and
reports new findings to a FalconCore dashboard. Also scans with ClamAV, watches
autostart items (EDR persistence), and reports device compliance posture (disk
encryption, antivirus, auto-updates, screen lock, password manager, firewall). Runs as a system tray app or
headless (--console / background service).
"""

from . import __version__  # single source of truth: falconcore_agent/__init__.py

DEFAULT_SERVER_URL = "https://falconcore.io"

import os
import sys
import json
import time
import socket
import subprocess
import requests
import hashlib
import threading
from datetime import datetime, timedelta
from pathlib import Path
import uuid
import psutil
import platform
import argparse


def _safe_console():
    """Windows code pages (cp1252 etc.) can't encode the emoji in our messages; when output is
    redirected there, printing would raise UnicodeEncodeError. Replace unencodable characters instead."""
    for stream in (sys.stdout, sys.stderr):
        enc = (getattr(stream, "encoding", None) or "").lower().replace("-", "")
        if stream is not None and enc != "utf8" and hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(errors="replace")
            except Exception:
                pass


_safe_console()

try:
    from .detection import (Finding, classify_process, classify_connection, classify_download, _user_dirs,
                            load_ignores, is_ignored)
    from .state import AgentState, walk_files
    from . import quarantine as quarantine_store
    from . import service as service_mod
    from . import compliance as compliance_mod
    from .av import AVScanner, detection_findings, INSTALL_HELP as AV_INSTALL_HELP
    from .edr import PersistenceMonitor
    from .protection import Protection
    from . import macos_heuristics
except ImportError:  # running main.py directly
    from falconcore_agent.detection import (Finding, classify_process, classify_connection, classify_download,
                                            _user_dirs, load_ignores, is_ignored)
    from falconcore_agent.state import AgentState, walk_files
    from falconcore_agent import quarantine as quarantine_store
    from falconcore_agent import service as service_mod
    from falconcore_agent import compliance as compliance_mod
    from falconcore_agent.av import AVScanner, detection_findings, INSTALL_HELP as AV_INSTALL_HELP
    from falconcore_agent.edr import PersistenceMonitor
    from falconcore_agent.protection import Protection
    from falconcore_agent import macos_heuristics

# Try to import packaging for version comparison, fallback to simple comparison
try:
    from packaging import version
    PACKAGING_AVAILABLE = True
except ImportError:
    PACKAGING_AVAILABLE = False
    print("⚠️  packaging library not found - using simple version comparison")

# OpenTelemetry tracing (optional): pip install "falconcore-agent[tracing]", then FALCONCORE_TRACING=1
try:
    from opentelemetry import trace
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import BatchSpanProcessor
    from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.instrumentation.requests import RequestsInstrumentor
    OPENTELEMETRY_AVAILABLE = True
except ImportError:
    OPENTELEMETRY_AVAILABLE = False

try:
    import rumps
    RUMPS_AVAILABLE = True
except Exception:
    RUMPS_AVAILABLE = False

try:
    import pystray
    from pystray import MenuItem as item
    from PIL import Image, ImageDraw
    PYSTRAY_AVAILABLE = True
except Exception:  # ImportError, or no display on a headless Linux server (Xlib DisplayNameError)
    PYSTRAY_AVAILABLE = False

try:
    import tkinter as tk
    from tkinter import messagebox, simpledialog
    TKINTER_AVAILABLE = True
except Exception:
    TKINTER_AVAILABLE = False

# Minimal no-op tracing, used when OpenTelemetry is missing or tracing is disabled
# Create minimal trace module for compatibility
class NoOpTracer:
    def start_as_current_span(self, name):
        return NoOpSpan()

class NoOpSpan:
    def __enter__(self):
        return self
    def __exit__(self, *args):
        pass
    def set_attribute(self, key, value):
        pass
    def add_event(self, name, attributes=None):
        pass
    def record_exception(self, exception):
        pass
    def set_status(self, status):
        pass

class NoOpTrace:
    def NoOpTracer(self):
        return NoOpTracer()
    def Status(self, code, message=None):
        return None
    StatusCode = type('StatusCode', (), {'ERROR': 'ERROR', 'OK': 'OK'})


if not OPENTELEMETRY_AVAILABLE:
    trace = NoOpTrace()


def default_config_path():
    """Per-user config location: ~/.config/falconcore/agent.json or %APPDATA%\\FalconCore\\agent.json"""
    if platform.system() == "Windows":
        base = os.environ.get("APPDATA", os.path.expanduser("~"))
        return os.path.join(base, "FalconCore", "agent.json")
    return os.path.join(os.path.expanduser("~"), ".config", "falconcore", "agent.json")


class FalconCoreAgent:
    def __init__(self, config_file=None, server_url=None, enroll_token=None):
        self.config_file = config_file or default_config_path()
        self._migrate_legacy_config()
        self.config = self.load_config()
        self.server_url = (server_url or self.config.get('server_url') or DEFAULT_SERVER_URL).rstrip('/')
        self.enroll_token = enroll_token or self.config.get('enroll_token')
        # Credentials are only valid for the server (and account) that issued them
        same_server = self.config.get('server_url', '').rstrip('/') == self.server_url
        same_account = not enroll_token or enroll_token == self.config.get('enroll_token')
        self.agent_id = self.config.get('agent_id') if same_server and same_account else None
        self.api_key = self.config.get('api_key') if same_server and same_account else None
        self.scan_interval = self.config.get('scan_interval', 300)  # 5 minutes
        # Folders checked against DLP rules (any file type); Downloads is also checked for risky executables
        self.dlp_paths = self.config.get('dlp_paths') or ['~/Downloads', '~/Desktop', '~/Documents']
        self.dlp_max_file_mb = int(self.config.get('dlp_max_file_mb', 200))
        self.dlp_max_files = int(self.config.get('dlp_max_files', 20000))
        self.state = AgentState(os.path.join(os.path.dirname(self.config_file), "agent-state.json"),
                                realert_seconds=int(self.config.get('realert_hours', 24)) * 3600)
        self.ignores = load_ignores(self.config)
        self.ignored_count = 0
        state_dir = os.path.dirname(self.config_file)
        # Antivirus (ClamAV), EDR persistence and compliance posture
        self.av_enabled = self.config.get('av_enabled', True)
        self.av_action = self.config.get('av_action', 'report')  # report | quarantine
        # 2.6: ClamAV (on-write, hourly, weekly full, own signatures), threat intel / C2, sinkhole,
        # file integrity, log analysis, rootkit checks, behavior + ransomware, reputation + ML
        self.protection = Protection(self, state_dir, self.config)
        self.av = self.protection.av
        self.edr_enabled = self.config.get('edr_enabled', True)
        self.persistence = PersistenceMonitor(os.path.join(state_dir, "edr-state.json"))
        self.behavior_enabled = self.config.get('behavior_enabled', True) and platform.system() == "Darwin"
        self.signatures = macos_heuristics.SignatureCache(os.path.join(state_dir, "codesign-cache.json"))
        self.posture_interval = int(self.config.get('posture_interval_minutes', 60)) * 60
        self.last_posture_sent = 0.0
        self.last_posture = None
        self.current_findings = []
        self.running = False
        
        # System information
        self.os_type = platform.system().lower()
        self.os_version = platform.release()
        self.os_arch = platform.machine()
        self.hostname = socket.gethostname()
        self.mac_address = self.get_mac_address()
        
        # Security monitoring data
        self.file_hashes = {}
        self.known_processes = set()
        self.network_connections = []
        self.last_scan_time = None
        self.threat_count = 0
        self.status = "Initializing..."
        
        # System tray state
        self.is_scanning = False
        self.alerts = []
        self.scan_logs = []  # Detailed scan logs for analysis
        self.false_positive_count = 0
        self.legitimate_threat_count = 0
        
        # DLP (Data Loss Prevention)
        self.dlp_config = {}
        self.dlp_rules = []
        self.dlp_enabled = False
        self.last_dlp_config_update = None
        
        # File Quarantine System
        self.quarantine_dir = os.path.expanduser("~/FalconCore/Quarantine")
        self.quarantine_metadata_file = os.path.expanduser("~/FalconCore/quarantine_metadata.json")
        self.quarantined_files = {}  # Cache of quarantined file metadata
        self.setup_quarantine_directory()
        
        # Update Management
        self.current_version = __version__
        self.update_check_interval = 3600  # Check every hour
        self.last_update_check = None
        self.update_available = False
        self.latest_version = None
        
        # Optional OpenTelemetry tracing
        self.setup_tracing()
        
        print(f"🦅 FalconCore Agent v{self.current_version}")
        print(f"🖥️  OS: {self.os_type} {self.os_version} ({self.os_arch})")
        print(f"🏠 Host: {self.hostname}")
        print(f"🌐 Server: {self.server_url}")
        print(f"🔄 Update check: PyPI, hourly (notify only; nothing is installed without your OK)")

    def setup_tracing(self):
        """Optional OpenTelemetry tracing, off unless FALCONCORE_TRACING=1.

        Spans go over OTLP/HTTP to OTEL_EXPORTER_OTLP_ENDPOINT (default http://localhost:4318),
        which Jaeger, Grafana Tempo and most collectors accept. Nothing is sent to FalconCore."""
        if not OPENTELEMETRY_AVAILABLE or os.environ.get("FALCONCORE_TRACING") != "1":
            if os.environ.get("FALCONCORE_TRACING") == "1":
                print('⚠️  FALCONCORE_TRACING=1 but OpenTelemetry is missing: pip install "falconcore-agent[tracing]"')
            self.tracer = NoOpTracer()
            return
        try:
            resource = Resource.create({
                "service.name": "falconcore-agent",
                "service.version": __version__,
                "host.name": self.hostname,
                "host.arch": self.os_arch,
                "os.type": self.os_type,
                "os.version": self.os_version,
            })
            provider = TracerProvider(resource=resource)
            provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter()))  # reads OTEL_EXPORTER_OTLP_* env vars
            trace.set_tracer_provider(provider)
            self.tracer = trace.get_tracer(__name__)
            RequestsInstrumentor().instrument()
            endpoint = os.environ.get("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT") or os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT", "http://localhost:4318")
            print(f"✅ OpenTelemetry tracing on (OTLP to {endpoint})")
        except Exception as e:
            print(f"⚠️  Tracing disabled: {e}")
            self.tracer = NoOpTracer()

    setup_jaeger_tracing = setup_tracing  # 2.3 name

    def check_for_updates(self):
        """Check PyPI for new agent versions"""
        with self.tracer.start_as_current_span("check_for_updates") as span:
            try:
                span.set_attribute("update.current_version", self.current_version)
                
                # Check if enough time has passed since last check
                if self.last_update_check:
                    time_since_check = time.time() - self.last_update_check
                    if time_since_check < self.update_check_interval:
                        span.add_event("update_check_skipped", {"time_remaining": self.update_check_interval - time_since_check})
                        return False
                
                print("🔄 Checking for agent updates...")
                
                # Query PyPI for package information
                response = requests.get(
                    "https://pypi.org/pypi/falconcore-agent/json",
                    timeout=10
                )
                
                if response.status_code == 200:
                    package_info = response.json()
                    latest_version = package_info['info']['version']
                    self.latest_version = latest_version
                    
                    span.set_attribute("update.latest_version", latest_version)
                    span.set_attribute("update.pypi_status", "success")
                    
                    # Compare versions
                    if self._compare_versions(latest_version, self.current_version):
                        self.update_available = True
                        print(f"🆕 Update available: v{self.current_version} → v{latest_version}")
                        span.add_event("update_available", {
                            "current": self.current_version,
                            "latest": latest_version
                        })
                        return True
                    else:
                        print(f"✅ Agent is up to date (v{self.current_version})")
                        span.add_event("up_to_date")
                        self.update_available = False
                        return False
                else:
                    print(f"⚠️  Failed to check for updates: HTTP {response.status_code}")
                    span.set_attribute("update.pypi_status", "failed")
                    span.set_status(trace.Status(trace.StatusCode.ERROR, f"HTTP {response.status_code}"))
                    return False
                    
            except Exception as e:
                print(f"❌ Update check error: {e}")
                span.record_exception(e)
                span.set_status(trace.Status(trace.StatusCode.ERROR, str(e)))
                return False
            finally:
                self.last_update_check = time.time()

    def install_update(self):
        """Install the latest version using pip"""
        with self.tracer.start_as_current_span("install_update") as span:
            try:
                if not self.update_available or not self.latest_version:
                    print("⚠️  No update available")
                    span.add_event("no_update_available")
                    return False
                
                print(f"📦 Installing update v{self.latest_version}...")
                span.set_attribute("update.target_version", self.latest_version)
                span.add_event("update_started")
                
                # Use pip to upgrade the package
                result = subprocess.run([
                    sys.executable, "-m", "pip", "install",
                    f"falconcore-agent=={self.latest_version}"
                ], capture_output=True, text=True, timeout=300)
                
                span.set_attribute("update.exit_code", result.returncode)
                
                if result.returncode == 0:
                    print(f"✅ Successfully updated to v{self.latest_version}")
                    print("🔄 Agent will restart to apply update...")
                    span.add_event("update_successful")
                    
                    # Schedule restart after brief delay
                    threading.Timer(5.0, self.restart_agent).start()
                    return True
                else:
                    print(f"❌ Update failed: {result.stderr}")
                    span.add_event("update_failed", {"error": result.stderr})
                    span.set_status(trace.Status(trace.StatusCode.ERROR, result.stderr))
                    return False
                    
            except subprocess.TimeoutExpired:
                print("❌ Update timed out after 5 minutes")
                span.add_event("update_timeout")
                span.set_status(trace.Status(trace.StatusCode.ERROR, "Update timeout"))
                return False
            except Exception as e:
                print(f"❌ Update installation error: {e}")
                span.record_exception(e)
                span.set_status(trace.Status(trace.StatusCode.ERROR, str(e)))
                return False

    def _compare_versions(self, latest, current):
        """Compare version strings with or without packaging library"""
        try:
            if PACKAGING_AVAILABLE:
                return version.parse(latest) > version.parse(current)
            else:
                # Simple version comparison for basic semantic versioning
                latest_parts = [int(x) for x in latest.split('.')]
                current_parts = [int(x) for x in current.split('.')]
                
                # Pad shorter version with zeros
                max_len = max(len(latest_parts), len(current_parts))
                latest_parts.extend([0] * (max_len - len(latest_parts)))
                current_parts.extend([0] * (max_len - len(current_parts)))
                
                return latest_parts > current_parts
        except Exception as e:
            print(f"⚠️  Version comparison error: {e}")
            return False

    def restart_agent(self):
        """Restart the agent (after an update) with the same arguments."""
        try:
            print("🔄 Restarting agent...")
            self.running = False
            self.state.save()
            cmd = [sys.executable, "-m", "falconcore_agent"] + sys.argv[1:]
            if platform.system() == "Windows":
                subprocess.Popen(cmd, close_fds=True)
                os._exit(0)
            os.execv(sys.executable, cmd)
        except Exception as e:
            print(f"❌ Restart failed: {e}")

    def _migrate_legacy_config(self):
        """2.1.x wrote falconcore-agent.json in the working directory; move it to the per-user path."""
        legacy = os.path.abspath("falconcore-agent.json")
        if not os.path.exists(self.config_file) and os.path.exists(legacy):
            try:
                os.makedirs(os.path.dirname(self.config_file), exist_ok=True)
                with open(legacy) as src:
                    old = json.load(src)
                # Keep settings, but drop credentials and server addresses from other servers
                # (2.1.x configs often point at retired dev servers such as *.replit.dev or localhost).
                server = str(old.get("server_url", "")).rstrip("/")
                if server != DEFAULT_SERVER_URL:
                    for k in ("server_url", "agent_id", "api_key", "enroll_token", "registered_at", "company_id"):
                        old.pop(k, None)
                with open(self.config_file, "w") as dst:
                    json.dump(old, dst, indent=2)
                try:
                    os.chmod(self.config_file, 0o600)
                except OSError:
                    pass
                print(f"ℹ️  Migrated settings from {legacy} to {self.config_file}"
                      + ("" if server == DEFAULT_SERVER_URL else f" (ignored old server {server}; enroll again with --token)"))
            except Exception as e:
                print(f"⚠️  Could not migrate legacy config: {e}")

    def load_config(self):
        """Load agent configuration from file"""
        if os.path.exists(self.config_file):
            try:
                with open(self.config_file, 'r') as f:
                    return json.load(f)
            except Exception as e:
                print(f"Error loading config: {e}")
                return {}
        return {}
    
    def save_config(self):
        """Save agent configuration to file"""
        try:
            os.makedirs(os.path.dirname(self.config_file), exist_ok=True)
            with open(self.config_file, 'w') as f:
                json.dump(self.config, f, indent=2)
            try:
                os.chmod(self.config_file, 0o600)  # contains the agent API key
            except Exception:
                pass
        except Exception as e:
            print(f"Error saving config: {e}")

    def get_mac_address(self):
        """Get MAC address of the machine"""
        try:
            import uuid
            return ':'.join(['{:02x}'.format((uuid.getnode() >> i) & 0xff) for i in range(0,48,8)][::-1])
        except:
            return "00:00:00:00:00:00"
    
    def setup_quarantine_directory(self):
        """Set up quarantine directory and load existing metadata with enhanced security"""
        try:
            # Create quarantine directory with secure permissions
            os.makedirs(self.quarantine_dir, mode=0o700, exist_ok=True)
            
            # Ensure directory has proper restrictive permissions (owner only)
            try:
                os.chmod(self.quarantine_dir, 0o700)
                print(f"🔐 Quarantine directory secured with 0o700 permissions")
            except Exception as e:
                print(f"⚠️  Warning: Could not set secure permissions on quarantine directory: {e}")
            
            # Verify directory ownership and warn if not owned by current user
            try:
                dir_stat = os.stat(self.quarantine_dir)
                current_uid = os.getuid() if hasattr(os, 'getuid') else None
                if current_uid is not None and dir_stat.st_uid != current_uid:
                    print(f"⚠️  Warning: Quarantine directory not owned by current user (uid: {current_uid} vs {dir_stat.st_uid})")
            except Exception as e:
                print(f"⚠️  Warning: Could not verify quarantine directory ownership: {e}")
            
            # Create parent directory for metadata if needed with secure permissions
            metadata_parent = os.path.dirname(self.quarantine_metadata_file)
            os.makedirs(metadata_parent, mode=0o700, exist_ok=True)
            
            # Secure the metadata file location
            try:
                os.chmod(metadata_parent, 0o700)
            except Exception as e:
                print(f"⚠️  Warning: Could not secure metadata directory: {e}")
            
            # Load existing quarantine metadata
            self.load_quarantine_metadata()
            
            # Verify integrity of existing quarantined files
            self.verify_quarantine_integrity()
            
            print(f"🔒 Quarantine system initialized: {self.quarantine_dir}")
            print(f"📋 Quarantine metadata: {len(self.quarantined_files)} files tracked")
            
            # Create a quarantine manifest for integrity checking
            self.create_quarantine_manifest()
            
        except Exception as e:
            print(f"⚠️  Warning: Failed to initialize quarantine system: {e}")
            print("   Quarantine functionality will be disabled")
            
    def verify_quarantine_integrity(self):
        """Verify the integrity of existing quarantined files"""
        if not self.quarantined_files:
            return
            
        print(f"🔍 Verifying integrity of {len(self.quarantined_files)} quarantined files...")
        
        corrupted_files = []
        missing_files = []
        
        for file_id, metadata in self.quarantined_files.items():
            quarantine_path = metadata.get('quarantine_path')
            if not quarantine_path:
                continue
                
            try:
                if not os.path.exists(quarantine_path):
                    missing_files.append(file_id)
                    print(f"⚠️  Missing quarantined file: {quarantine_path}")
                    continue
                
                # Check file size matches metadata
                current_size = os.path.getsize(quarantine_path)
                original_metadata = metadata.get('original_metadata', {})
                expected_size = original_metadata.get('size', metadata.get('file_size', 0))
                
                if current_size != expected_size:
                    corrupted_files.append(file_id)
                    print(f"⚠️  Size mismatch for quarantined file: {quarantine_path}")
                    print(f"     Expected: {expected_size} bytes, Found: {current_size} bytes")
                
                # Verify file permissions are secure
                file_stat = os.stat(quarantine_path)
                if file_stat.st_mode & 0o077:  # Check if group/other have any permissions
                    print(f"⚠️  Insecure permissions on quarantined file: {quarantine_path}")
                    try:
                        os.chmod(quarantine_path, 0o600)
                        print(f"   Fixed permissions for: {quarantine_path}")
                    except Exception as e:
                        print(f"   Could not fix permissions: {e}")
                        
            except Exception as e:
                print(f"⚠️  Error verifying quarantined file {quarantine_path}: {e}")
                corrupted_files.append(file_id)
        
        # Report integrity status
        if missing_files or corrupted_files:
            print(f"⚠️  Quarantine integrity issues found:")
            if missing_files:
                print(f"   Missing files: {len(missing_files)}")
            if corrupted_files:
                print(f"   Corrupted files: {len(corrupted_files)}")
        else:
            print(f"✅ All quarantined files verified successfully")
    
    def create_quarantine_manifest(self):
        """Create a manifest file for quarantine integrity checking"""
        try:
            manifest_path = os.path.join(self.quarantine_dir, "quarantine_manifest.json")
            
            manifest = {
                'created_at': datetime.now().isoformat(),
                'agent_id': self.agent_id,
                'hostname': self.hostname,
                'total_files': len(self.quarantined_files),
                'integrity_verification': {
                    'last_verified': datetime.now().isoformat(),
                    'status': 'verified'
                }
            }
            
            with open(manifest_path, 'w') as f:
                json.dump(manifest, f, indent=2)
            
            # Secure the manifest file
            os.chmod(manifest_path, 0o600)
            
        except Exception as e:
            print(f"⚠️  Warning: Could not create quarantine manifest: {e}")
    
    def load_quarantine_metadata(self):
        """Load quarantine metadata from file"""
        try:
            if os.path.exists(self.quarantine_metadata_file):
                with open(self.quarantine_metadata_file, 'r') as f:
                    self.quarantined_files = json.load(f)
        except Exception as e:
            print(f"⚠️  Warning: Failed to load quarantine metadata: {e}")
            self.quarantined_files = {}
    
    def save_quarantine_metadata(self):
        """Save quarantine metadata to file"""
        try:
            with open(self.quarantine_metadata_file, 'w') as f:
                json.dump(self.quarantined_files, f, indent=2)
        except Exception as e:
            print(f"⚠️  Warning: Failed to save quarantine metadata: {e}")
    
    def quarantine_file(self, file_path, violation_info):
        """Actually quarantine a file by moving it to the quarantine directory"""
        with self.tracer.start_as_current_span("quarantine_file") as span:
            try:
                span.set_attribute("quarantine.file_path", file_path)
                span.set_attribute("quarantine.rule_id", violation_info.get('ruleId', 'unknown'))
                
                if not os.path.exists(file_path):
                    error_msg = "File not found"
                    print(f"⚠️  File not found for quarantine: {file_path}")
                    span.add_event("quarantine_failed", {"reason": "file_not_found"})
                    span.set_status(trace.Status(trace.StatusCode.ERROR, error_msg))
                    return False, error_msg
                
                if not os.path.exists(self.quarantine_dir):
                    error_msg = "Quarantine directory not available"
                    print(f"⚠️  Quarantine directory not available: {self.quarantine_dir}")
                    span.add_event("quarantine_failed", {"reason": "quarantine_dir_unavailable"})
                    span.set_status(trace.Status(trace.StatusCode.ERROR, error_msg))
                    return False, error_msg
                
                # Capture complete file metadata BEFORE moving
                file_stat = os.stat(file_path)
                is_symlink = os.path.islink(file_path)
                is_hardlink = file_stat.st_nlink > 1
                
                # Get file ownership and permissions (cross-platform)
                file_metadata = {
                    'size': file_stat.st_size,
                    'mode': oct(file_stat.st_mode),
                    'uid': file_stat.st_uid,
                    'gid': file_stat.st_gid,
                    'ctime': datetime.fromtimestamp(file_stat.st_ctime).isoformat(),
                    'mtime': datetime.fromtimestamp(file_stat.st_mtime).isoformat(),
                    'atime': datetime.fromtimestamp(file_stat.st_atime).isoformat(),
                    'is_symlink': is_symlink,
                    'is_hardlink': is_hardlink,
                    'inode': file_stat.st_ino,
                    'nlinks': file_stat.st_nlink
                }
                
                # For symlinks, also capture the target
                if is_symlink:
                    try:
                        symlink_target = os.readlink(file_path)
                        file_metadata['symlink_target'] = symlink_target
                        print(f"🔗 Symlink detected: {file_path} -> {symlink_target}")
                        span.add_event("symlink_detected", {"target": symlink_target})
                    except Exception as e:
                        file_metadata['symlink_target'] = f"Error reading target: {e}"
                        print(f"⚠️  Warning: Could not read symlink target: {e}")
                
                # Cross-platform owner information
                try:
                    import pwd
                    import grp
                    file_metadata['owner_name'] = pwd.getpwuid(file_stat.st_uid).pw_name
                    file_metadata['group_name'] = grp.getgrgid(file_stat.st_gid).gr_name
                except (ImportError, KeyError, OSError):
                    # Windows or when user/group doesn't exist
                    file_metadata['owner_name'] = f"uid:{file_stat.st_uid}"
                    file_metadata['group_name'] = f"gid:{file_stat.st_gid}"
                
                span.set_attribute("quarantine.file_size", file_metadata['size'])
                span.set_attribute("quarantine.is_symlink", is_symlink)
                span.set_attribute("quarantine.is_hardlink", is_hardlink)
                
                # Generate unique quarantine filename with timestamp
                timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
                file_name = os.path.basename(file_path)
                quarantine_filename = f"{timestamp}_{file_name}"
                quarantine_path = os.path.join(self.quarantine_dir, quarantine_filename)
                
                # Handle filename collisions
                counter = 1
                while os.path.exists(quarantine_path):
                    quarantine_filename = f"{timestamp}_{counter}_{file_name}"
                    quarantine_path = os.path.join(self.quarantine_dir, quarantine_filename)
                    counter += 1
                
                # Move file to quarantine (preserves metadata when possible)
                import shutil
                if is_symlink:
                    # For symlinks, copy the link itself, not the target
                    shutil.copy2(file_path, quarantine_path, follow_symlinks=False)
                    os.remove(file_path)
                else:
                    shutil.move(file_path, quarantine_path)
                
                # Set secure permissions on quarantined file (read-only)
                try:
                    os.chmod(quarantine_path, 0o600)  # Only owner can read/write
                except Exception as e:
                    print(f"⚠️  Warning: Could not set secure permissions on quarantined file: {e}")
                
                # Verify file integrity after move
                try:
                    post_move_size = os.path.getsize(quarantine_path)
                    if post_move_size != file_metadata['size']:
                        print(f"⚠️  Warning: File size mismatch after quarantine move")
                        span.add_event("integrity_warning", {"size_mismatch": True})
                except Exception as e:
                    print(f"⚠️  Warning: Could not verify quarantined file integrity: {e}")
                
                # Create comprehensive metadata entry
                quarantine_metadata = {
                    'original_path': file_path,
                    'quarantine_path': quarantine_path,
                    'quarantine_filename': quarantine_filename,
                    'quarantined_at': datetime.now().isoformat(),
                    'file_hash': violation_info.get('fileHash', 'unknown'),
                    'rule_id': violation_info.get('ruleId', 'unknown'),
                    'rule_name': violation_info.get('ruleName', 'unknown'),
                    'violation_type': violation_info.get('violationType', 'unknown'),
                    'severity': violation_info.get('severity', 'medium'),
                    'user_context': violation_info.get('userContext', 'unknown'),
                    'agent_id': self.agent_id,
                    'hostname': self.hostname,
                    # Original file metadata
                    'original_metadata': file_metadata
                }
                
                # Store metadata
                file_id = str(uuid.uuid4())
                self.quarantined_files[file_id] = quarantine_metadata
                self.save_quarantine_metadata()
                
                print(f"🔒 QUARANTINED: {file_name}")
                print(f"   Original: {file_path}")
                print(f"   Quarantine: {quarantine_path}")
                print(f"   Rule: {violation_info.get('ruleName', 'Unknown')}")
                print(f"   Original size: {file_metadata['size']} bytes")
                print(f"   Owner: {file_metadata.get('owner_name', 'unknown')}")
                if is_symlink:
                    print(f"   Symlink target: {file_metadata.get('symlink_target', 'unknown')}")
                if is_hardlink:
                    print(f"   Warning: File has {file_metadata['nlinks']} hard links")
                
                span.add_event("file_quarantined_successfully", {
                    "quarantine_path": quarantine_path,
                    "file_size": file_metadata['size']
                })
                span.set_attribute("quarantine.success", True)
                
                return True, quarantine_path
                
            except Exception as e:
                error_msg = f"Failed to quarantine file: {e}"
                print(f"❌ {error_msg}")
                span.record_exception(e)
                span.set_status(trace.Status(trace.StatusCode.ERROR, str(e)))
                return False, error_msg

    def register_agent(self, force=False):
        """Register agent with FalconCore server (once; credentials are reused on restart)"""
        if self.agent_id and self.api_key and not force:
            print(f"✅ Using existing registration (ID: {self.agent_id})")
            return True
        try:
            # The server generates its own agent_id, so we don't send one
            headers = {'x-enroll-token': self.enroll_token} if self.enroll_token else {}
            response = requests.post(
                f"{self.server_url}/api/agent/register",
                json={
                    'hostname': self.hostname,
                    'mac_address': self.mac_address,
                    'os_version': f"{self.os_type} {self.os_version}",
                    'agent_version': __version__,
                    'enroll_token': self.enroll_token,
                },
                headers=headers,
                timeout=30
            )
            
            if response.status_code == 200:
                result = response.json()
                self.agent_id = result.get('agent_id')  # Server returns agent_id
                self.api_key = result.get('api_key')   # Server returns api_key
                
                # Save config
                self.config.update({
                    'agent_id': self.agent_id,
                    'api_key': self.api_key,
                    'server_url': self.server_url,
                    'enroll_token': self.enroll_token,
                    'registered_at': datetime.now().isoformat()
                })
                self.save_config()
                
                print(f"✅ Agent registered successfully (ID: {self.agent_id})")
                return True
            else:
                print(f"❌ Registration failed: HTTP {response.status_code}")
                try:
                    error_msg = response.json().get('error', 'Unknown error')
                    print(f"   Error: {error_msg}")
                except:
                    print(f"   Response: {response.text}")
                return False
                
        except Exception as e:
            print(f"❌ Registration error: {e}")
            return False

    def send_heartbeat(self):
        """Send heartbeat to server"""
        with self.tracer.start_as_current_span("send_heartbeat") as span:
            try:
                span.set_attribute("api.operation", "heartbeat")
                span.set_attribute("api.endpoint", f"{self.server_url}/api/agent/heartbeat")
                span.set_attribute("agent.status", self.status)
                span.set_attribute("agent.threat_count", self.threat_count)
                
                response = requests.post(
                    f"{self.server_url}/api/agent/heartbeat",
                    json={
                        'agent_id': self.agent_id,
                        'status': self.status,
                        'lastScan': self.last_scan_time,
                        'threatCount': self.threat_count
                    },
                    headers={'x-agent-api-key': self.api_key},
                    timeout=10
                )
                
                span.set_attribute("http.status_code", response.status_code)
                success = response.status_code == 200
                if response.status_code == 401:
                    print("⚠️  Server rejected agent key; re-registering")
                    self.register_agent(force=True)
                
                if success:
                    span.add_event("heartbeat_sent_successfully")
                else:
                    span.add_event("heartbeat_failed", {"status_code": response.status_code})
                    span.set_status(trace.Status(trace.StatusCode.ERROR, f"HTTP {response.status_code}"))
                
                return success
                
            except Exception as e:
                print(f"❌ Heartbeat error: {e}")
                span.record_exception(e)
                span.set_status(trace.Status(trace.StatusCode.ERROR, str(e)))
                return False

    def fetch_dlp_config(self):
        """Fetch DLP configuration from server"""
        try:
            response = requests.get(
                f"{self.server_url}/api/agent/dlp/config",
                headers={'x-agent-api-key': self.api_key} if self.api_key else {},
                timeout=10
            )
            
            if response.status_code == 200:
                self.dlp_config = response.json()
                self.dlp_rules = self.dlp_config.get('rules', [])
                self.dlp_enabled = self.dlp_config.get('enabled', False)
                self.last_dlp_config_update = datetime.now()
                
                print(f"🛡️  DLP Config updated: {len(self.dlp_rules)} rules, enabled: {self.dlp_enabled}")
                
                # Log DLP rules for debugging
                for rule in self.dlp_rules:
                    print(f"   📋 Rule: {rule.get('description', 'Unknown')} ({rule.get('action', 'log')})")
            else:
                print(f"⚠️  Failed to fetch DLP config: {response.status_code}")
                
        except Exception as e:
            print(f"❌ Error fetching DLP config: {e}")

    def check_dlp_violations(self, file_path, file_hash, operation_type="file_access"):
        """Check if file hash violates any DLP rules and perform appropriate actions"""
        if not self.dlp_enabled or not self.dlp_rules:
            return None
            
        if not file_hash or self.state.is_restored(file_path, file_hash):
            return None
        file_hash = file_hash.lower()
        for rule in self.dlp_rules:
            if rule.get('ruleType') == 'file_hash' and str(rule.get('ruleValue', '')).strip().lower() == file_hash:
                action = rule.get('action', 'log').lower()
                if action == 'alert':  # older dashboards; same meaning as warn
                    action = 'warn'
                if action in ('log', 'warn') and self.state.recently_reported(f"dlp.file_hash:{file_path}:{file_hash}"):
                    # file is still there and was already reported; don't send it again every scan
                    return {'ruleId': rule.get('id'), 'ruleName': rule.get('description', 'Unknown Rule'),
                            'filePath': file_path, 'fileHash': file_hash, 'actionTaken': action,
                            'severity': rule.get('severity', 'medium'), 'actionStatus': 'already_reported',
                            'quarantinePath': None}
                
                violation = {
                    'ruleId': rule.get('id'),
                    'ruleName': rule.get('description', 'Unknown Rule'),
                    'agentId': self.agent_id,
                    'filePath': file_path,
                    'fileName': os.path.basename(file_path),
                    'fileHash': file_hash,
                    'violationType': operation_type,
                    'actionTaken': action,
                    'severity': rule.get('severity', 'medium'),
                    'userContext': os.getenv('USER', 'unknown'),
                    'detectedAt': datetime.now().isoformat(),
                    'actionStatus': 'pending',
                    'actionMessage': '',
                    'quarantinePath': None
                }
                
                print(f"🚨 DLP VIOLATION: {violation['fileName']} matches rule '{violation['ruleName']}'")
                print(f"   Action: {action.upper()}")
                
                # Perform the action based on rule
                success, message = self.perform_dlp_action(file_path, action, violation)
                
                # Update violation with action results
                violation['actionStatus'] = 'success' if success else 'failed'
                violation['actionMessage'] = message
                
                if success and action in ['quarantine', 'block']:
                    violation['quarantinePath'] = message  # message contains quarantine path on success
                
                # Add enhanced metadata for comprehensive violation reporting
                violation.update({
                    'agentVersion': self.current_version,
                    'osType': self.os_type,
                    'reportedAt': datetime.now().isoformat(),
                    'actionDuration': None  # Could be enhanced to track timing
                })
                
                # Report violation to server with updated status (resilient to failures)
                try:
                    reporting_success = self.report_dlp_violation(violation)
                    if reporting_success:
                        print(f"✅ Violation reported to server successfully")
                    else:
                        print(f"⚠️  Violation report failed, but agent continues running")
                        # Store violation locally for later retry if needed
                        self.store_failed_violation_report(violation)
                except Exception as e:
                    print(f"❌ Exception during violation reporting: {e}")
                    print(f"   Agent continues running - violation stored locally")
                    self.store_failed_violation_report(violation)
                
                return violation
        
        return None
    
    def perform_dlp_action(self, file_path, action, violation_info):
        """Perform the specified DLP action on a file"""
        try:
            if action == 'quarantine':
                success, result = self.quarantine_file(file_path, violation_info)
                if success:
                    return True, result  # result is quarantine path
                else:
                    return False, f"Quarantine failed: {result}"
                    
            elif action == 'block':
                # For now, we treat 'block' the same as quarantine
                # In a full implementation, this might delete the file or prevent access
                print(f"⛔ BLOCKING file: {os.path.basename(file_path)}")
                success, result = self.quarantine_file(file_path, violation_info)
                if success:
                    return True, result  # quarantine path
                else:
                    return False, f"Block/quarantine failed: {result}"
                    
            elif action == 'warn':
                print(f"⚠️  WARNING: File {os.path.basename(file_path)} violates DLP rule but action is WARN only")
                return True, "Warning issued - no file action taken"
                
            elif action == 'log':
                print(f"📝 LOGGED: DLP violation for {os.path.basename(file_path)} - no action taken")
                return True, "Violation logged - no file action taken"
                
            else:
                print(f"❓ Unknown DLP action '{action}' for file {os.path.basename(file_path)}")
                return False, f"Unknown action type: {action}"
                
        except Exception as e:
            error_msg = f"DLP action '{action}' failed for {os.path.basename(file_path)}: {e}"
            print(f"❌ {error_msg}")
            return False, error_msg

    def report_dlp_violation(self, violation):
        """Report DLP violation to server"""
        with self.tracer.start_as_current_span("report_dlp_violation") as span:
            try:
                span.set_attribute("api.operation", "report_dlp_violation")
                span.set_attribute("api.endpoint", f"{self.server_url}/api/agent/dlp/violation")
                span.set_attribute("violation.rule_id", violation.get('ruleId', 'unknown'))
                span.set_attribute("violation.severity", violation.get('severity', 'unknown'))
                span.set_attribute("violation.action_status", violation.get('actionStatus', 'unknown'))
                
                response = requests.post(
                    f"{self.server_url}/api/agent/dlp/violation",
                    json=violation,
                    headers={'x-agent-api-key': self.api_key},
                    timeout=10
                )
                
                span.set_attribute("http.status_code", response.status_code)
                
                if response.status_code == 200:
                    print(f"✅ DLP violation reported successfully")
                    span.add_event("violation_reported_successfully")
                    return True
                else:
                    error_msg = f"HTTP {response.status_code}"
                    try:
                        error_detail = response.json().get('error', error_msg)
                        print(f"⚠️  Failed to report DLP violation: {error_detail}")
                        span.add_event("violation_report_failed", {"error": error_detail})
                    except:
                        print(f"⚠️  Failed to report DLP violation: {error_msg}")
                        span.add_event("violation_report_failed", {"error": error_msg})
                    span.set_status(trace.Status(trace.StatusCode.ERROR, error_msg))
                    return False
                    
            except Exception as e:
                error_msg = f"Error reporting DLP violation: {e}"
                print(f"❌ {error_msg}")
                span.record_exception(e)
                span.set_status(trace.Status(trace.StatusCode.ERROR, str(e)))
                return False

    def store_failed_violation_report(self, violation):
        """Store failed violation reports locally for potential retry"""
        try:
            failed_reports_file = self.failed_reports_file()
            
            # Create directory if it doesn't exist
            os.makedirs(os.path.dirname(failed_reports_file), mode=0o700, exist_ok=True)
            
            # Load existing failed reports
            failed_reports = []
            if os.path.exists(failed_reports_file):
                try:
                    with open(failed_reports_file, 'r') as f:
                        failed_reports = json.load(f)
                except Exception as e:
                    print(f"⚠️  Warning: Could not load existing failed reports: {e}")
                    failed_reports = []
            
            # Add new failed report with timestamp
            failed_report_entry = {
                'failed_at': datetime.now().isoformat(),
                'retry_count': 0,
                'violation': violation
            }
            
            failed_reports.append(failed_report_entry)
            
            # Keep only the last 100 failed reports to prevent unlimited growth
            if len(failed_reports) > 100:
                failed_reports = failed_reports[-100:]
            
            # Save updated failed reports
            with open(failed_reports_file, 'w') as f:
                json.dump(failed_reports, f, indent=2)
            
            # Secure the failed reports file
            os.chmod(failed_reports_file, 0o600)
            
            print(f"📋 Stored failed violation report locally for later retry")
            
        except Exception as e:
            print(f"⚠️  Warning: Could not store failed violation report: {e}")

    def failed_reports_file(self):
        return os.path.expanduser("~/FalconCore/failed_violation_reports.json")

    def retry_failed_violation_reports(self, max_retries=10):
        """Re-send DLP violation reports that failed earlier (e.g. while offline).
        Reports that keep failing are dropped after max_retries attempts."""
        path = self.failed_reports_file()
        if not self.api_key or not os.path.exists(path):
            return 0
        try:
            with open(path) as f:
                pending = json.load(f)
        except Exception:
            return 0
        if not pending:
            return 0
        sent, keep = 0, []
        for i, entry in enumerate(pending):
            try:
                ok = self.report_dlp_violation(entry.get('violation', {}))
            except Exception:
                ok = False
            if ok:
                sent += 1
                continue
            entry['retry_count'] = entry.get('retry_count', 0) + 1
            if entry['retry_count'] < max_retries:
                keep.append(entry)
            if sent == 0:
                # the first report failed too: server probably unreachable, try the rest next time
                keep.extend(pending[i + 1:])
                break
        try:
            if keep:
                with open(path, 'w') as f:
                    json.dump(keep, f, indent=2)
                os.chmod(path, 0o600)
            else:
                os.remove(path)
        except Exception as e:
            print(f"⚠️  Could not update failed reports file: {e}")
        if sent:
            print(f"📤 Re-sent {sent} stored DLP violation report{'s' if sent != 1 else ''}")
        return sent

    def analyze_false_positive(self, detection_type, item_name, details):
        """Kept for API compatibility with 2.1/2.2. Detection now uses precise rules
        (see falconcore_agent.detection), so nothing is reported as a 'false positive'."""
        return False, "Matched a detection rule"

    def _record_scan_log(self, finding, reported):
        self.scan_logs.append({
            'type': {'process': 'Process Detection', 'network': 'Network Detection', 'file': 'File Detection'}.get(finding.kind, 'Detection'),
            'item': finding.details.get('name') or finding.details.get('remote_addr') or os.path.basename(finding.details.get('path', '') or '') or finding.rule,
            'status': 'Potential Threat',
            'reason': finding.title,
            'details': f"rule={finding.rule} severity={finding.severity}" + ("" if reported else " (already reported)"),
        })
        if len(self.scan_logs) > 50:
            self.scan_logs = self.scan_logs[-50:]

    def scan_processes(self):
        """Scan running processes with precise rules (miner/keylogger names, mining-pool
        command lines, programs running from temp/Downloads). Returns a list of Findings."""
        with self.tracer.start_as_current_span("scan_processes") as span:
            findings = []
            current = set()
            total = 0
            temp_dirs = _user_dirs()
            for proc in psutil.process_iter(['pid', 'name', 'exe', 'cmdline', 'cpu_percent']):
                total += 1
                try:
                    info = proc.info
                    name = info.get('name') or ''
                    current.add(name)
                    f = classify_process(name, exe=info.get('exe'), cmdline=info.get('cmdline'),
                                         pid=info.get('pid'), cpu_percent=info.get('cpu_percent') or 0,
                                         temp_dirs=temp_dirs)
                    if f:
                        findings.append(f)
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                    continue
            self.known_processes = current
            span.set_attribute("scan.total_processes", total)
            span.set_attribute("scan.suspicious_processes", len(findings))
            return findings

    def scan_network(self):
        """Flag established connections to classic C2 / backdoor / mining-pool ports."""
        with self.tracer.start_as_current_span("scan_network") as span:
            findings = []
            try:
                connections = psutil.net_connections(kind='inet')
            except Exception:  # AccessDenied / PermissionError / RuntimeError (macOS proc_pidinfo)
                # macOS needs root for system-wide sockets; fall back to our own user's processes
                connections = []
                for proc in psutil.process_iter(['pid', 'name']):
                    try:
                        getter = getattr(proc, 'net_connections', None) or proc.connections
                        for c in getter(kind='inet'):
                            connections.append((c, proc.pid, proc.info.get('name')))
                    except Exception:
                        continue
            names = {}
            for item in connections:
                # psutil's connection records are namedtuples (7 fields), so isinstance(item, tuple)
                # is true for them too; only our own (conn, pid, name) fallback triples are unpacked.
                if type(item) is tuple and len(item) == 3:
                    conn, pid, pname = item
                else:
                    conn, pid, pname = item, getattr(item, 'pid', None), None
                if conn.status != psutil.CONN_ESTABLISHED or not conn.raddr:
                    continue
                if pname is None and pid:
                    if pid not in names:
                        try:
                            names[pid] = psutil.Process(pid).name()
                        except (psutil.NoSuchProcess, psutil.AccessDenied):
                            names[pid] = None
                    pname = names[pid]
                f = classify_connection(conn.raddr.ip, conn.raddr.port,
                                        local_port=conn.laddr.port if conn.laddr else None,
                                        pid=pid, process_name=pname)
                if f:
                    findings.append(f)
            span.set_attribute("scan.total_connections", len(connections))
            span.set_attribute("scan.suspicious_connections", len(findings))
            return findings

    def scan_files(self):
        """Hash files in the DLP folders (cached by size+mtime), enforce DLP rules on any
        file type, and flag executable-type downloads. Returns a list of Findings."""
        with self.tracer.start_as_current_span("scan_files") as span:
            findings = []
            downloads = os.path.join(os.path.expanduser("~"), "Downloads") + os.sep
            have_rules = self.dlp_enabled and bool(self.dlp_rules)
            roots = self.dlp_paths if have_rules else [downloads]
            seen_paths = set()
            total = 0
            for path, st in walk_files(roots, max_size_bytes=self.dlp_max_file_mb * 1024 * 1024,
                                       max_files=self.dlp_max_files):
                total += 1
                seen_paths.add(path)
                in_downloads = path.startswith(downloads)
                risky = in_downloads and classify_download(path) is not None
                if not have_rules and not risky:
                    continue
                digest = self.state.hash_for(path, st)
                if have_rules and digest:
                    violation = self.check_dlp_violations(path, digest, "file_scan")
                    if violation:
                        findings.append(Finding(
                            "file", "dlp.file_hash",
                            violation.get('severity', 'medium') if violation.get('severity') in ('low', 'medium', 'high', 'critical') else 'medium',
                            f"DLP rule '{violation['ruleName']}' matched {os.path.basename(path)} ({violation['actionTaken']})",
                            f"dlp.file_hash:{path}:{digest}",
                            {"path": path, "sha256": digest, "rule_id": violation.get('ruleId'),
                             "action": violation.get('actionTaken'), "action_status": violation.get('actionStatus'),
                             "quarantine_path": violation.get('quarantinePath')}))
                        continue
                if risky:
                    f = classify_download(path, digest, st.st_size)
                    if f:
                        findings.append(f)
            if total < self.dlp_max_files:
                self.state.prune_missing(seen_paths)
            span.set_attribute("scan.total_files", total)
            span.set_attribute("scan.suspicious_files", len(findings))
            return findings

    def calculate_file_hash(self, file_path):
        """Calculate SHA256 hash of file (cached)"""
        return self.state.hash_for(file_path)

    def _finding_log(self, f):
        level = 'ERROR' if f.severity in ('high', 'critical') else 'WARN' if f.severity == 'medium' else 'INFO'
        return {
            'timestamp': datetime.now().isoformat(),
            'level': level,
            'check_type': f.details.get('category') or {'process': 'process_monitoring', 'network': 'network_monitoring',
                                                          'file': 'file_monitoring'}.get(f.kind, f.kind),
            'message': f.title,
            'threat_score': f.score,
            'details': {**f.details, 'rule': f.rule, 'severity': f.severity},
        }

    def scan_persistence(self):
        """EDR: new or suspicious autostart items (LaunchAgents, systemd, Run keys, ...)."""
        if not self.edr_enabled:
            return []
        return self.persistence.scan()

    def scan_behavior(self):
        """macOS behavioral engine: code signing, provenance, process lineage, command lines."""
        if not self.behavior_enabled:
            return []
        return macos_heuristics.scan(psutil, self.signatures)

    def run_av_scan(self, full=False):
        """Scan with ClamAV (files changed since the last scan, or everything with full=True)."""
        if not self.av_enabled:
            return None
        return self.protection.run_av(full=full, trigger="manual" if full else "scheduled")

    def is_ignored(self, finding):
        return is_ignored(finding, self.ignores)

    def scan_protection(self):
        """Behavior scoring (Linux/Windows) and live C2 check of established connections."""
        return self.protection.scan_live()

    def report_posture(self, force=False):
        """Collect device compliance posture and send it to the server (hourly by default)."""
        if not force and time.time() - self.last_posture_sent < self.posture_interval:
            return None
        posture = compliance_mod.collect_posture()
        posture["av"] = {"enabled": self.av_enabled, "action": self.av_action, "lastScan": self.av.last_result}
        try:
            posture["protection"] = self.protection.status()
        except Exception as e:
            posture["protection"] = {"error": str(e)[:200]}
        try:  # on Linux the firewall module's nftables/iptables set is the host firewall
            fw = self.protection.firewall.status
            checks = posture.get("checks") or {}
            if fw.get("state") == "applied" and fw.get("hostFirewall") and \
                    (checks.get("firewall") or {}).get("status") != "pass":
                checks["firewall"] = {"status": "pass", "detail": "FalconCore firewall module is enforcing the console policy"}
        except Exception:
            pass
        posture["agentVersion"] = __version__
        posture["hostname"] = self.hostname
        posture["username"] = self._login_user()
        self.last_posture = posture
        if not self.api_key:
            return posture
        try:
            r = requests.post(f"{self.server_url}/api/agent/posture",
                              json={'agent_id': self.agent_id, 'posture': posture},
                              headers={'x-agent-api-key': self.api_key}, timeout=30)
            if r.status_code == 200:
                self.last_posture_sent = time.time()
            elif r.status_code == 404:
                self.last_posture_sent = time.time()  # older server without posture support
            else:
                print(f"⚠️  Posture report failed: HTTP {r.status_code}")
        except Exception as e:
            print(f"⚠️  Posture report error: {e}")
        return posture

    @staticmethod
    def _login_user():
        try:
            import getpass
            return getpass.getuser()
        except Exception:
            return None

    def submit_scan_results(self, scan_data):
        """Submit new findings to the server. Returns True if nothing needed sending or the POST succeeded."""
        with self.tracer.start_as_current_span("submit_scan_results") as span:
            try:
                if not self.api_key:
                    print("⚠️  Not registered; scan results kept locally")
                    return False
                findings = scan_data.get('new_findings', [])
                if not findings:
                    return True
                logs = [self._finding_log(f) for f in findings[:200]]
                response = requests.post(
                    f"{self.server_url}/api/agent/logs",
                    json={'agent_id': self.agent_id, 'logs': logs},
                    headers={'x-agent-api-key': self.api_key},
                    timeout=30
                )
                span.set_attribute("http.status_code", response.status_code)
                span.set_attribute("logs.count", len(logs))
                if response.status_code == 200:
                    return True
                if response.status_code == 401 and self.register_agent(force=True):
                    return self.submit_scan_results(scan_data)
                print(f"❌ Submit failed: HTTP {response.status_code}")
                return False
            except Exception as e:
                print(f"❌ Submit error: {e}")
                span.record_exception(e)
                return False

    def run_security_scan(self):
        """Run a full scan; report only findings that are new (or re-alert after 24h)."""
        if self.is_scanning:
            return []
        self.is_scanning = True
        self.status = "Scanning..."
        with self.tracer.start_as_current_span("security_scan") as span:
            try:
                print(f"🔍 Starting security scan at {datetime.now():%Y-%m-%d %H:%M:%S}")
                findings = []
                for scanner in (self.scan_processes, self.scan_network, self.scan_files, self.scan_persistence,
                                self.scan_behavior, self.scan_protection):
                    try:
                        findings += scanner()
                    except Exception as e:  # one broken scanner must not stop the others
                        print(f"⚠️  {scanner.__name__} failed: {e}")
                        span.record_exception(e)
                kept = [f for f in findings if not is_ignored(f, self.ignores)]
                self.ignored_count = len(findings) - len(kept)
                findings = kept
                new = self.state.filter_new(findings)
                new_keys = {f.key for f in new}
                for f in findings:
                    self._record_scan_log(f, f.key in new_keys)
                self.legitimate_threat_count = len(findings)
                self.current_findings = findings
                self.threat_count = len(findings)

                submitted = self.submit_scan_results({'new_findings': new})
                if not submitted:
                    # put them back so they are retried next scan
                    for f in new:
                        self.state.seen.pop(f.key, None)
                self.state.save()

                for f in new:
                    print(f"   🚩 [{f.severity.upper()}] {f.title}")
                print(f"✅ Scan completed - {len(findings)} active findings, {len(new)} new"
                      + (f", {self.ignored_count} excluded by your settings" if self.ignored_count else "")
                      + ("" if submitted else " (not yet sent to server)"))
                span.set_attribute("scan.total_threats", len(findings))
                span.set_attribute("scan.new_findings", len(new))

                self.last_scan_time = datetime.now().isoformat()
                self.status = f"Active - {len(findings)} findings" if findings else "Active - all clear"
                if new:
                    alert = f"⚠️ {len(new)} new security finding{'s' if len(new) != 1 else ''}"
                    self.alerts.append(alert)
                    self.alerts = self.alerts[-10:]
                return findings
            except Exception as e:
                print(f"❌ Scan error: {e}")
                self.status = f"Error: {str(e)[:50]}"
                span.record_exception(e)
                return []
            finally:
                self.is_scanning = False

    def start_monitoring(self):
        """Start continuous monitoring in background thread"""
        self.running = True
        
        # Fetch DLP configuration
        self.fetch_dlp_config()
        
        def monitor_loop():
            while self.running:
                if not self.is_scanning:
                    self.run_security_scan()
                    self.send_heartbeat()
                    self.retry_failed_violation_reports()
                    self.protection.tick()  # before posture, so the first report carries engine results
                    self.report_posture()
                    
                    # Check for agent updates (respects hourly interval)
                    self.check_for_updates()
                    
                    # Refresh DLP config every hour
                    if (not self.last_dlp_config_update or 
                        (datetime.now() - self.last_dlp_config_update).total_seconds() > 3600):
                        self.fetch_dlp_config()
                
                time.sleep(self.scan_interval)
        
        monitor_thread = threading.Thread(target=monitor_loop, daemon=True)
        monitor_thread.start()
        self.protection.start()
        print(f"✅ Monitoring started with {self.scan_interval}s interval")

    def stop_monitoring(self):
        """Stop monitoring"""
        self.running = False
        self.protection.stop()
        self.status = "Stopped"
        print("🛑 Monitoring stopped")

    def generate_security_summary(self):
        """Human-readable summary of the current findings (shown in the tray / console)."""
        if not self.last_scan_time:
            return "No scan has run yet."
        findings = sorted(self.current_findings, key=lambda f: -f.score)
        lines = ["🔍 SECURITY SUMMARY", "=" * 30,
                 f"Last scan: {self.last_scan_time[:19].replace('T', ' ')}",
                 f"Active findings: {len(findings)}", ""]
        if not findings:
            lines.append("✅ All clear. Nothing suspicious found.")
            return "\n".join(lines)
        icons = {"critical": "🛑", "high": "🔴", "medium": "🟠", "low": "🟡"}
        for f in findings[:15]:
            lines.append(f"{icons.get(f.severity, '•')} [{f.severity.upper()}] {f.title}")
        if len(findings) > 15:
            lines.append(f"... and {len(findings) - 15} more (see your FalconCore dashboard)")
        return "\n".join(lines)


class FalconCoreTrayApp:
    """System tray application wrapper"""
    
    def __init__(self, server_url=None, enroll_token=None, console=False, config_file=None):
        self.agent = FalconCoreAgent(config_file=config_file, server_url=server_url, enroll_token=enroll_token)
        if console:
            self.run_console_mode()
            return
        
        # Initialize system tray based on platform and available libraries
        self.os_system = platform.system()
        
        if self.os_system == 'Darwin' and RUMPS_AVAILABLE:
            print("🍎 Using native macOS system tray (rumps)")
            self.use_rumps()
        elif PYSTRAY_AVAILABLE:
            print(f"🖥️  Using cross-platform system tray for {self.os_system}")
            self.use_pystray()
        else:
            print(f"❌ No system tray library available for {self.os_system}. Running in console mode...")
            self.run_console_mode()

    def use_rumps(self):
        """Use rumps for macOS system tray"""
        app = rumps.App("FalconCore", "🦅")
        
        @rumps.clicked("Status")
        def show_status(sender):
            rumps.alert(f"FalconCore Agent Status", self.agent.status)
        
        @rumps.clicked("Start Scan")
        def start_scan(sender):
            if not self.agent.is_scanning:
                threading.Thread(target=self.agent.run_security_scan, daemon=True).start()
        
        @rumps.clicked("View Alerts")
        def view_alerts(sender):
            if self.agent.alerts:
                rumps.alert("Recent Alerts", "\n".join(self.agent.alerts[-5:]))
            else:
                rumps.alert("No Alerts", "No security alerts detected")
        
        def security_summary(sender):
            summary = self.agent.generate_security_summary()
            rumps.alert("Security Summary", summary)
        
        @rumps.clicked("Settings")
        def settings(sender):
            response = rumps.Window(
                message="Enter scan interval (seconds):",
                default_text=str(self.agent.scan_interval),
                ok="Save",
                cancel="Cancel"
            ).run()
            
            if response.clicked:
                try:
                    new_interval = int(response.text)
                    if new_interval >= 60:  # Minimum 1 minute
                        self.agent.scan_interval = new_interval
                        self.agent.config['scan_interval'] = new_interval
                        self.agent.save_config()
                        rumps.alert("Settings Saved", f"Scan interval updated to {new_interval} seconds")
                except ValueError:
                    rumps.alert("Invalid Input", "Please enter a valid number")
        
        @rumps.clicked("Security Summary")
        def security_summary(sender):
            summary = self.agent.generate_security_summary()
            rumps.alert("Security Summary", summary)
        
        app.menu = [
            "Status",
            "Security Summary",
            rumps.separator,
            "Start Scan",
            "View Alerts",
            rumps.separator,
            "Settings"
        ]
        
        # Register and start monitoring
        if self.agent.register_agent():
            self.agent.start_monitoring()
        
        app.run()

    def use_pystray(self):
        """Use pystray for cross-platform system tray"""
        def create_image():
            # Create a falcon-like icon
            image = Image.new('RGBA', (64, 64), color=(0, 0, 0, 0))
            draw = ImageDraw.Draw(image)
            
            # Draw falcon head/beak shape
            draw.ellipse([10, 15, 50, 45], fill='#2D5A27', outline='#1A3D1A')  # Head
            draw.polygon([(50, 30), (60, 25), (60, 35)], fill='#FFA500')  # Beak
            draw.ellipse([35, 22, 42, 29], fill='#FFD700')  # Eye
            
            # Add threat indicator if threats detected
            if self.agent.threat_count > 0:
                draw.ellipse([45, 10, 60, 25], fill='#FF4444', outline='#CC0000')  # Red alert
                
            return image

        def show_status(icon, item):
            if TKINTER_AVAILABLE:
                self.show_status_dialog()
            else:
                print(f"📊 Status: {self.agent.status}")
                print(f"🕐 Last scan: {self.agent.last_scan_time}")
                print(f"⚠️  Threats: {self.agent.threat_count}")

        def start_scan(icon, item):
            if not self.agent.is_scanning:
                threading.Thread(target=self.agent.run_security_scan, daemon=True).start()

        def view_alerts(icon, item):
            if self.agent.alerts:
                if TKINTER_AVAILABLE:
                    alert_text = "\n".join(self.agent.alerts[-10:])
                    self.show_alert_dialog("Recent Alerts", alert_text)
                else:
                    print("📋 Recent Alerts:")
                    for alert in self.agent.alerts[-10:]:
                        print(f"  • {alert}")
            else:
                if TKINTER_AVAILABLE:
                    self.show_alert_dialog("No Alerts", "No security alerts detected")
                else:
                    print("✅ No security alerts detected")

        def open_dashboard(icon, item):
            import webbrowser
            dashboard_url = f"{self.agent.server_url}/dashboard"
            try:
                webbrowser.open(dashboard_url)
            except:
                if TKINTER_AVAILABLE:
                    self.show_alert_dialog("Error", f"Could not open dashboard at {dashboard_url}")

        def open_settings(icon, item):
            if TKINTER_AVAILABLE:
                self.show_settings_dialog()
            else:
                print(f"⚙️  Current scan interval: {self.agent.scan_interval} seconds")

        def show_security_summary(icon, item):
            summary = self.agent.generate_security_summary()
            if TKINTER_AVAILABLE:
                self.show_summary_dialog(summary)
            else:
                print(summary)

        def quit_app(icon, item):
            self.agent.stop_monitoring()
            icon.stop()

        def check_updates_manual(icon, item):
            """Manual update check from menu"""
            threading.Thread(target=self.agent.check_for_updates, daemon=True).start()

        def install_update_manual(icon, item):
            """Manual update installation from menu"""
            if self.agent.update_available:
                threading.Thread(target=self.agent.install_update, daemon=True).start()
            else:
                print("⚠️ No update available")

        # Create menu
        menu = pystray.Menu(
            item('Status', show_status),
            item('Security Summary', show_security_summary),
            pystray.Menu.SEPARATOR,
            item('Start Scan', start_scan),
            item('View Alerts', view_alerts),
            pystray.Menu.SEPARATOR,
            item('Dashboard', open_dashboard),
            item('Settings', open_settings),
            pystray.Menu.SEPARATOR,
            item('Check Updates', check_updates_manual),
            item('Install Update', install_update_manual, enabled=lambda _: self.agent.update_available),
            pystray.Menu.SEPARATOR,
            item('Quit', quit_app)
        )

        # Create and run tray icon
        icon = pystray.Icon("FalconCore", create_image(), menu=menu)
        
        # Register and start monitoring
        if self.agent.register_agent():
            self.agent.start_monitoring()
        
        icon.run()

    def show_status_dialog(self):
        """Show detailed status in GUI dialog"""
        if not TKINTER_AVAILABLE:
            return
            
        root = tk.Tk()
        root.withdraw()  # Hide main window
        
        status_text = f"""FalconCore Security Agent
        
Status: {self.agent.status}
Last Scan: {self.agent.last_scan_time or 'Never'}
Threats Detected: {self.agent.threat_count}
Scan Interval: {self.agent.scan_interval} seconds
Agent ID: {self.agent.agent_id[:8] if self.agent.agent_id else 'None'}...
Server: {self.agent.server_url}
OS: {self.agent.os_type} {self.agent.os_version}"""
        
        messagebox.showinfo("FalconCore Status", status_text)
        root.destroy()

    def show_summary_dialog(self, summary):
        """Show security summary in GUI dialog"""
        if not TKINTER_AVAILABLE:
            return
            
        root = tk.Tk()
        root.withdraw()  # Hide main window
        
        # Create a scrollable text window for long summaries
        top = tk.Toplevel(root)
        top.title("FalconCore Security Summary")
        top.geometry("600x500")
        
        # Add scrollable text widget
        text_frame = tk.Frame(top)
        text_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        scrollbar = tk.Scrollbar(text_frame)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        
        text_widget = tk.Text(text_frame, yscrollcommand=scrollbar.set, wrap=tk.WORD, font=("Monaco", 10))
        text_widget.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        
        scrollbar.config(command=text_widget.yview)
        
        # Insert summary text
        text_widget.insert(tk.END, summary)
        text_widget.config(state=tk.DISABLED)  # Make read-only
        
        # Add close button
        close_button = tk.Button(top, text="Close", command=lambda: [top.destroy(), root.destroy()])
        close_button.pack(pady=5)
        
        # Center the window
        top.transient(root)
        top.grab_set()
        root.wait_window(top)

    def show_alert_dialog(self, title, message):
        """Show alert dialog"""
        if not TKINTER_AVAILABLE:
            return
            
        root = tk.Tk()
        root.withdraw()  # Hide main window
        messagebox.showinfo(title, message)
        root.destroy()

    def show_settings_dialog(self):
        """Show settings configuration dialog"""
        if not TKINTER_AVAILABLE:
            return
            
        root = tk.Tk()
        root.withdraw()  # Hide main window
        
        new_interval = tk.simpledialog.askinteger(
            "Settings",
            f"Enter scan interval in seconds\n(Current: {self.agent.scan_interval}s, Minimum: 60s):",
            initialvalue=self.agent.scan_interval,
            minvalue=60,
            maxvalue=3600
        )
        
        if new_interval and new_interval != self.agent.scan_interval:
            self.agent.scan_interval = new_interval
            self.agent.config['scan_interval'] = new_interval
            self.agent.save_config()
            messagebox.showinfo("Settings", f"Scan interval updated to {new_interval} seconds")
            
        root.destroy()

    def run_console_mode(self):
        """Fallback console mode"""
        print("🖥️  Running in console mode (system tray not available)")
        
        if self.agent.register_agent():
            self.agent.start_monitoring()
            
            try:
                if not sys.stdin or not sys.stdin.isatty():
                    # Headless (service / launchd / systemd): just keep monitoring
                    while True:
                        time.sleep(3600)
                while True:
                    command = input("\nCommands: [s]can, [q]uit, [status]: ").strip().lower()
                    
                    if command in ['q', 'quit', 'exit']:
                        break
                    elif command in ['s', 'scan']:
                        if not self.agent.is_scanning:
                            self.agent.run_security_scan()
                        else:
                            print("Scan already in progress...")
                    elif command in ['status']:
                        print(f"Status: {self.agent.status}")
                        print(f"Last scan: {self.agent.last_scan_time}")
                        print(f"Threat count: {self.agent.threat_count}")
                    else:
                        print("Unknown command")
                        
            except KeyboardInterrupt:
                pass
            finally:
                self.agent.stop_monitoring()
                print("\n🛑 Agent stopped")


def quarantine_main(argv):
    """falconcore-agent quarantine list | restore <id> [--to PATH]"""
    parser = argparse.ArgumentParser(prog="falconcore-agent quarantine",
                                     description="List or restore files the agent quarantined.")
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--config", help="Path to agent config file")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list", help="List quarantined files", parents=[common])
    r = sub.add_parser("restore", help="Move a quarantined file back to where it was", parents=[common])
    r.add_argument("id", help="Quarantine id (or a unique prefix of 4+ characters) from 'list'")
    r.add_argument("--to", help="Restore to this path instead of the original location")
    args = parser.parse_args(argv)

    entries = quarantine_store.load()
    if args.cmd == "list":
        if not entries:
            print("Quarantine is empty.")
            return 0
        for qid, m in sorted(entries.items(), key=lambda kv: kv[1].get('quarantined_at', '')):
            print(f"{qid[:8]}  {m.get('quarantined_at', '')[:19]}  {m.get('rule_name', 'unknown rule')}")
            print(f"          {m.get('original_path')}")
        return 0

    config_file = args.config or default_config_path()
    state = AgentState(os.path.join(os.path.dirname(config_file), "agent-state.json"))
    ok, msg, _ = quarantine_store.restore(args.id, state=state, dest=args.to)
    print(("✅ " if ok else "❌ ") + msg)
    if ok:
        print("   This file won't be quarantined again unless it changes.")
    return 0 if ok else 1


def _load_json(path):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def status_main(argv):
    """falconcore-agent status: offline summary plus a server and PyPI check."""
    parser = argparse.ArgumentParser(prog="falconcore-agent status",
                                     description="Show enrollment, server reachability, service and update status.")
    parser.add_argument("--config", help="Path to agent config file")
    parser.add_argument("--offline", action="store_true", help="Don't contact the server or PyPI")
    args = parser.parse_args(argv)
    config_file = args.config or default_config_path()
    cfg = _load_json(config_file) or {}
    server = (cfg.get("server_url") or DEFAULT_SERVER_URL).rstrip("/")
    enrolled = bool(cfg.get("agent_id") and cfg.get("api_key"))
    state = _load_json(os.path.join(os.path.dirname(config_file), "agent-state.json")) or {}
    q = quarantine_store.load()
    failed = _load_json(os.path.expanduser("~/FalconCore/failed_violation_reports.json")) or []
    ign = load_ignores(cfg)
    n_ign = sum(len(v) for v in ign.values())

    print(f"FalconCore Agent {__version__}  (Python {platform.python_version()}, {platform.system()} {platform.release()})")
    print(f"Config:     {config_file}" + ("" if os.path.exists(config_file) else "  (not created yet)"))
    print(f"Server:     {server}")
    if enrolled:
        print(f"Enrolled:   yes, agent {cfg['agent_id']}" + (f" since {cfg['registered_at'][:10]}" if cfg.get('registered_at') else ""))
    else:
        print("Enrolled:   no. Run: falconcore-agent --token <token from your dashboard>")
    print(f"Interval:   every {int(cfg.get('scan_interval', 300))}s, DLP folders: {', '.join(cfg.get('dlp_paths') or ['~/Downloads', '~/Desktop', '~/Documents'])}")
    print(f"Findings:   {len(state.get('seen', {}))} tracked, {len(state.get('hashes', {}))} file hashes cached")
    print(f"Exclusions: {n_ign or 'none'}")
    print(f"Quarantine: {len(q)} file{'s' if len(q) != 1 else ''}" + (" (falconcore-agent quarantine list)" if q else ""))
    if failed:
        print(f"Pending:    {len(failed)} DLP report{'s' if len(failed) != 1 else ''} waiting to be re-sent")
    print(f"Service:    {service_mod.status()}")

    ok = True
    if not args.offline:
        try:
            # an empty log batch authenticates the key without changing anything but "last seen"
            r = requests.post(f"{server}/api/agent/logs", json={"agent_id": cfg.get("agent_id"), "logs": []},
                              headers={"x-agent-api-key": cfg.get("api_key", "")}, timeout=10)
            if enrolled and r.status_code == 200:
                print("Reachable:  yes, agent key accepted")
            elif r.status_code == 401:
                print("Reachable:  yes, but " + ("the server rejected this agent's key (re-enroll with --token)" if enrolled else "not enrolled"))
                ok = not enrolled
            elif r.status_code == 429:
                print("Reachable:  rate-limited or challenged (HTTP 429); try again later")
            else:
                print(f"Reachable:  unexpected HTTP {r.status_code}")
                ok = False
        except requests.RequestException as e:
            print(f"Reachable:  no ({e.__class__.__name__})")
            ok = False
        try:
            latest = requests.get("https://pypi.org/pypi/falconcore-agent/json", timeout=10).json()["info"]["version"]
            newer = version.parse(latest) > version.parse(__version__) if PACKAGING_AVAILABLE else latest != __version__
            print(f"Latest:     {latest}" + ("  (update: pip install --upgrade falconcore-agent)" if newer else "  (up to date)"))
        except Exception:
            print("Latest:     unknown (PyPI not reachable)")
    return 0 if ok else 1


def unenroll_main(argv):
    """Forget this device's agent id and API key (the device stays listed on the dashboard until removed there)."""
    parser = argparse.ArgumentParser(prog="falconcore-agent unenroll",
                                     description="Remove this device's credentials from the local config.")
    parser.add_argument("--config", help="Path to agent config file")
    args = parser.parse_args(argv)
    config_file = args.config or default_config_path()
    cfg = _load_json(config_file)
    if not cfg or not (cfg.get("agent_id") or cfg.get("api_key") or cfg.get("enroll_token")):
        print("This device isn't enrolled.")
        return 0
    for k in ("agent_id", "api_key", "enroll_token", "registered_at"):
        cfg.pop(k, None)
    with open(config_file, "w") as f:
        json.dump(cfg, f, indent=2)
    print("✅ Credentials removed. Remove the device from your dashboard too if you no longer need its history.")
    if service_mod.status() not in ("not installed", "unsupported"):
        print("   The background service is still installed: falconcore-agent service uninstall")
    return 0


SEVERITY_ORDER = ["low", "medium", "high", "critical"]


def compliance_main(argv):
    ap = argparse.ArgumentParser(prog="falconcore-agent compliance",
                                 description="Check this device's compliance posture: disk encryption, antivirus, "
                                             "auto-updates, screen lock, password manager and firewall.")
    ap.add_argument("--json", action="store_true", help="Print the posture as JSON")
    ap.add_argument("--send", action="store_true", help="Also send it to your FalconCore dashboard")
    ap.add_argument("--config", help="Path to agent config file")
    a = ap.parse_args(argv)
    if a.send:
        import contextlib, io
        with contextlib.redirect_stdout(io.StringIO()):
            agent = FalconCoreAgent(config_file=a.config)
        if not agent.api_key:
            print("Not enrolled. Run: falconcore-agent --token <token from your dashboard> --once", file=sys.stderr)
            return 1
        posture = agent.report_posture(force=True)
        sent = agent.last_posture_sent > 0
    else:
        posture, sent = compliance_mod.collect_posture(), False
    print(json.dumps(posture, indent=2) if a.json else compliance_mod.format_posture(posture))
    if a.send and not a.json:
        print("Sent to dashboard." if sent else "Could not send to the dashboard (see above).")
    return 0 if posture["compliant"] else 3


def av_main(argv):
    ap = argparse.ArgumentParser(prog="falconcore-agent av", description="Antivirus scanning with ClamAV.")
    sub = ap.add_subparsers(dest="cmd")
    sc = sub.add_parser("scan", help="Scan files with ClamAV (default: files changed since the last scan)")
    sc.add_argument("paths", nargs="*", help="Files or folders to scan")
    sc.add_argument("--full", action="store_true", help="Scan every file in the watched folders, not just changed ones")
    sc.add_argument("--send", action="store_true",
                    help="With PATHs: report the scan and any detections to the dashboard (and apply the configured AV action)")
    sub.add_parser("status", help="Show the ClamAV install and signature age")
    sub.add_parser("install-help", help="How to install ClamAV")
    ap.add_argument("--config", help="Path to agent config file")
    a = ap.parse_args(argv)
    if a.cmd == "install-help":
        print(AV_INSTALL_HELP)
        return 0
    if a.cmd in (None, "status"):
        st = compliance_mod.clamav_status()
        if not st.get("installed"):
            print("ClamAV: not installed\n\n" + AV_INSTALL_HELP)
            return 1
        print(f"ClamAV {st['version']} at {st['path']}\nSignatures: {st.get('signaturesDate') or 'unknown'}"
              f" ({st.get('signaturesAgeDays')} day(s) old{'' if st.get('fresh') else '; run freshclam'})")
        return 0
    import contextlib, io
    with contextlib.redirect_stdout(io.StringIO()):
        agent = FalconCoreAgent(config_file=a.config)
    if a.paths:
        if a.send and agent.agent_id:
            res = agent.protection.run_av(paths=a.paths, trigger="manual")
        else:
            res = agent.av.scan(paths=a.paths)
        hits = res["detections"]
        for path, sig in hits:
            print(f"🦠 {sig}: {path}")
        if res["error"]:
            print(f"⚠️  {res['error']}")
        print(f"Scanned {len(a.paths)} path(s) with {res['engine'] or 'nothing'}: {len(hits)} detection(s)")
        return 2 if hits else (1 if res["error"] else 0)
    res = agent.run_av_scan(full=a.full)
    if res and res["error"] and not res["engine"]:
        print("ClamAV is not installed.\n\n" + AV_INSTALL_HELP)
        return 1
    return 2 if res and res["detections"] else 0


def _quiet_agent(config=None):
    import contextlib, io
    with contextlib.redirect_stdout(io.StringIO()):
        return FalconCoreAgent(config_file=config)


def _print_findings(findings):
    icons = {"critical": "🛑", "high": "🔴", "medium": "🟠", "low": "🟡"}
    for f in findings:
        print(f"{icons.get(f.severity, '•')} [{f.severity.upper()}] {f.title}")
    if not findings:
        print("✅ No findings.")


def sinkhole_main(argv):
    ap = argparse.ArgumentParser(prog="falconcore-agent sinkhole",
                                 description="Domains and IPs blocked on this device from the falconcore.io console.")
    ap.add_argument("cmd", nargs="?", default="status", choices=["status", "apply", "clear"])
    ap.add_argument("--config", help="Path to agent config file (use the agent user's config when running with sudo)")
    a = ap.parse_args(argv)
    agent = _quiet_agent(a.config)
    sh = agent.protection.sinkhole
    if not sh:
        print("Sinkhole is turned off (sinkhole_enabled: false).")
        return 1
    if a.cmd == "clear":
        sh.console_rules, sh.local_rules = [], []
        sh.apply(force=True)
    elif agent.agent_id:
        if not agent.protection.sync_sinkhole(apply=a.cmd == "apply", force=True):
            print("⚠️  Could not reach the server; showing the last rules received.")
    elif a.cmd == "apply":
        sh.apply(force=True)
    rules = sh.active_rules()
    print(f"{len(rules)} rule(s)" + ("" if sh.runner.privileged else "  (no administrator rights: run with sudo to apply)"))
    for r in rules:
        st = sh.status.get(r["id"], {})
        print(f"  {r['kind']:6} {r['value']:40} {st.get('state', 'pending'):16} {r.get('source')}"
              + (f"  {st['message']}" if st.get("message") and st.get("state") != "applied" else ""))
    return 0


def firewall_main(argv):
    ap = argparse.ArgumentParser(prog="falconcore-agent firewall",
                                 description="Host firewall policy set in the falconcore.io console (Compliance modules).")
    ap.add_argument("cmd", nargs="?", default="status", choices=["status", "apply"])
    ap.add_argument("--config", help="Path to agent config file (use the agent user's config when running with sudo)")
    a = ap.parse_args(argv)
    agent = _quiet_agent(a.config)
    pr = agent.protection
    if agent.agent_id and not pr.sync_console(apply_firewall=a.cmd == "apply", force=True):
        print("⚠️  Could not reach the server; showing the last policy received.")
    fw = pr.firewall
    p = fw.policy
    st = fw.report()
    print(f"Firewall module: {'on' if p['enabled'] else 'off'}"
          + (f", inbound default {p['default_inbound']}, {len(p['rules'])} rule(s)" if p["enabled"] else "")
          + ("" if fw.runner.privileged else "  (no administrator rights: run with sudo to apply)"))
    print(f"State: {st.get('state')}" + (f" - {st['message']}" if st.get("message") else ""))
    if st.get("sshGuard"):
        print(f"Kept SSH open on port(s) {', '.join(map(str, st['sshGuard']))} so the default-deny policy can't lock you out.")
    for r in p["rules"]:
        rs = (st.get("rules") or {}).get(r["id"], {})
        print(f"  {r['direction']:3} {r['action']:5} {r['protocol']:4} {','.join(r['ports']) or 'all ports':16} "
              f"{r['remote']:20} {rs.get('state', 'pending')}")
    for rid, why in fw.rejected.items():
        print(f"  rejected {rid}: {why}")
    return 0


def run_main(argv):
    ap = argparse.ArgumentParser(prog="falconcore-agent run",
                                 description="Run one protection engine now and print what it finds.")
    ap.add_argument("engine", choices=["fim", "rootcheck", "logs", "intel", "sweep", "behavior", "onwrite", "status"])
    ap.add_argument("--send", action="store_true", help="Also report the results to the dashboard")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--config", help="Path to agent config file")
    a = ap.parse_args(argv)
    agent = _quiet_agent(a.config)
    pr = agent.protection
    import psutil as _ps
    findings, rec = [], None
    if a.engine == "status":
        print(json.dumps(pr.status(), indent=2, default=str))
        return 0
    if a.engine == "fim":
        findings, rec = pr.fim.run()
    elif a.engine == "rootcheck":
        from . import rootcheck as rc
        findings, rec = rc.run_all()
    elif a.engine == "logs":
        findings, _, rec = pr.logs.run()
    elif a.engine == "intel":
        rec = pr.intel.refresh_feeds()
        print(f"{len(pr.intel.list)} blocklist entries")
    elif a.engine == "sweep":
        from .threatintel import network_table_observations
        obs = network_table_observations(_ps)
        findings = pr.intel.check_addresses(obs, "manual-sweep")
        print(f"Checked {len(obs)} addresses against {len(pr.intel.list)} blocklist entries")
    elif a.engine == "behavior":
        findings = pr.scan_live()
    elif a.engine == "onwrite":
        pr.onwrite_since = time.time() - 3600
        findings = pr.watch_once()
    if rec:
        print(f"{rec.get('kind')}: scanned {rec.get('scanned')}, {rec.get('detections')} change(s)/detection(s)"
              + (f", error: {rec['error']}" if rec.get("error") else ""))
    if a.json:
        print(json.dumps([f.to_dict() for f in findings], indent=2, default=str))
    else:
        _print_findings(findings)
    if a.send:
        pr.report(findings)
        if rec:
            pr.record(rec)
    return 2 if any(f.severity in ("high", "critical") for f in findings) else 0


def file_main(argv):
    ap = argparse.ArgumentParser(prog="falconcore-agent file",
                                 description="Check files: ClamAV, reputation (hash lookups only) and the ML model.")
    ap.add_argument("paths", nargs="+")
    ap.add_argument("--offline", action="store_true", help="No hash lookups")
    ap.add_argument("--config", help="Path to agent config file")
    a = ap.parse_args(argv)
    agent = _quiet_agent(a.config)
    pr = agent.protection
    from . import ml as ml_mod
    mdl = ml_mod.model()
    thr = float(agent.config.get("ml_threshold") or (mdl.threshold if mdl else 0.5))
    clam = pr.av.scan(paths=a.paths, trigger="manual")
    hits = {p: s for p, s in clam["detections"]}
    worst = 0
    for p in a.paths:
        p = os.path.expanduser(p)
        if os.path.isdir(p):
            print(f"{p}: folder (ClamAV only)")
            continue
        prob = ml_mod.score_file(p, mdl) if mdl else None
        rep = pr.reputation or __import__("falconcore_agent.reputation", fromlist=["Reputation"]).Reputation(os.devnull, circl=False)
        f, info = rep.assess(p, clamav_hit=hits.get(p), ml_prob=prob, ml_threshold=thr, lookup=not a.offline)
        if pr.reputation:
            pr.reputation.save()
        info = info or {}
        verdict = (info.get("reputation") or {}).get("verdict", "unknown")
        print(f"{p}\n  sha256      {info.get('sha256')}\n  ClamAV      {hits.get(p) or ('clean' if clam['engine'] else 'not installed')}"
              f"\n  ML model    {'%.1f%% malicious (threshold %.1f%%)' % (prob * 100, thr * 100) if prob is not None else 'no model'}"
              f"\n  reputation  {verdict}\n  risk score  {info.get('score', 0)}/100" + (f"  ({', '.join(info.get('signals') or [])})" if info.get('signals') else ""))
        worst = max(worst, info.get("score", 0))
    return 2 if worst >= 60 else 0


def main(argv=None):
    """Main entry point"""
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "quarantine":
        sys.exit(quarantine_main(argv[1:]))
    if argv and argv[0] == "status":
        sys.exit(status_main(argv[1:]))
    if argv and argv[0] == "unenroll":
        sys.exit(unenroll_main(argv[1:]))
    if argv and argv[0] == "service":
        sys.exit(service_mod.main(argv[1:]))
    if argv and argv[0] == "compliance":
        sys.exit(compliance_main(argv[1:]))
    if argv and argv[0] == "av":
        sys.exit(av_main(argv[1:]))
    if argv and argv[0] == "sinkhole":
        sys.exit(sinkhole_main(argv[1:]))
    if argv and argv[0] == "reputation-server":
        from . import repserver
        sys.exit(repserver.main(argv[1:]))
    if argv and argv[0] == "firewall":
        sys.exit(firewall_main(argv[1:]))
    if argv and argv[0] == "run":
        sys.exit(run_main(argv[1:]))
    if argv and argv[0] == "file":
        sys.exit(file_main(argv[1:]))

    parser = argparse.ArgumentParser(
        prog="falconcore-agent",
        description="FalconCore Security Agent: endpoint threat detection and file-hash DLP, reporting to a FalconCore dashboard.",
        epilog=("More commands:\n"
                "  falconcore-agent status                   enrollment, server and service check\n"
                "  falconcore-agent service install          start in the background at login\n"
                "  falconcore-agent compliance [--send]      disk encryption, AV, updates, screen lock, ...\n"
                "  falconcore-agent av scan [PATH...|--full] scan with ClamAV\n"
                "  falconcore-agent file PATH...             ClamAV + reputation + ML verdict for files\n"
                "  falconcore-agent run ENGINE               fim|rootcheck|logs|intel|sweep|behavior|onwrite|status\n"
                "  falconcore-agent sinkhole status|apply    domains/IPs blocked from the console\n"
                "  falconcore-agent firewall status|apply    host firewall policy from the console\n"
                "  falconcore-agent reputation-server        shared, cached hash lookups for a fleet\n"
                "  falconcore-agent quarantine list|restore  manage quarantined files\n"
                "  falconcore-agent unenroll                 forget this device's credentials\n\n"
                "Docs: https://github.com/Falconcore-ofc/falconcore-agent"),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("server_url", nargs="?", help=argparse.SUPPRESS)  # 2.1.x positional form
    parser.add_argument("--server", help=f"FalconCore server URL (default: saved config or {DEFAULT_SERVER_URL})")
    parser.add_argument("--token", help="Enrollment token from your FalconCore dashboard (links this device to your account)")
    parser.add_argument("--console", action="store_true", help="Run without the system tray")
    parser.add_argument("--once", action="store_true", help="Run a single scan, print the findings and exit")
    parser.add_argument("--json", action="store_true", help="With --once: print findings as JSON")
    parser.add_argument("--fail-on", choices=SEVERITY_ORDER, metavar="SEVERITY",
                        help="With --once: exit with code 2 if any finding is at least this severity (low|medium|high|critical)")
    parser.add_argument("--config", help="Path to agent config file")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = parser.parse_args(argv)
    server_url = args.server or args.server_url

    if args.once:
        import contextlib
        # with --json keep stdout clean for the JSON document; progress goes to stderr
        with contextlib.redirect_stdout(sys.stderr) if args.json else contextlib.nullcontext():
            agent = FalconCoreAgent(config_file=args.config, server_url=server_url, enroll_token=args.token)
            registered = agent.register_agent()
            if registered:
                agent.fetch_dlp_config()
            findings = agent.run_security_scan()
        if args.json:
            print(json.dumps([f.to_dict() for f in findings], indent=2))
        elif not findings:
            print("✅ No findings.")
        if args.fail_on:
            floor = SEVERITY_ORDER.index(args.fail_on)
            if any(SEVERITY_ORDER.index(f.severity) >= floor for f in findings if f.severity in SEVERITY_ORDER):
                sys.exit(2)
        sys.exit(0)

    print("🦅 FalconCore Security Agent")
    print("=" * 50)
    try:
        FalconCoreTrayApp(server_url=server_url, enroll_token=args.token, console=args.console, config_file=args.config)
    except KeyboardInterrupt:
        pass
    except Exception as e:
        print(f"❌ Failed to start application: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()