"""Rootkit and system-tampering checks, like OSSEC/Wazuh rootcheck.

  rootcheck.known_file        a file or folder known from public rootkits/backdoors exists (critical)
  rootcheck.ld_preload        /etc/ld.so.preload lists a library: classic userland rootkit hook (high)
  rootcheck.dyld_insert       DYLD_INSERT_LIBRARIES set for launchd (macOS userland hook) (high)
  rootcheck.hidden_process    a process answers signals but is missing from /proc (high)
  rootcheck.promiscuous       a network interface is in promiscuous mode (sniffing) (medium)
  rootcheck.dev_file          a regular file hidden in /dev (high)
  rootcheck.suid_tmp          a setuid/setgid program in a temp folder (high)
  rootcheck.world_writable    a world-writable file in /etc (medium)
  rootcheck.hosts_hijack      the hosts file redirects a security/update domain (high)
  rootcheck.uid0              an account other than root has UID 0 (critical)
"""

import glob
import os
import platform
import re
import stat
import subprocess
import time

from .detection import Finding

# From OSSEC's rootkit_files.txt and public reports, trimmed to unambiguous paths.
KNOWN_FILES = {
    "/dev/.lib": "Ramen/various", "/dev/.lib/1iOn.sh": "Ramen worm", "/dev/ptyxx": "t0rn/Ambient",
    "/usr/lib/libproc.a": "Ambient (ARK)", "/dev/.rd": "Romanian rootkit", "/usr/src/.puta": "t0rn",
    "/usr/info/.t0rn": "t0rn", "/lib/ldlibps.so": "t0rn", "/lib/ldlibpstree.so": "t0rn",
    "/usr/bin/sourcemask": "Showtee/Romanian", "/usr/bin/ras2xm": "Showtee", "/dev/.oz": "Optickit",
    "/etc/rc.d/rsha": "rsha", "/usr/bin/xchk": "Optickit", "/usr/bin/xsf": "Optickit",
    "/dev/srd0": "Knark", "/lib/libext-2.so.7": "Adore", "/usr/lib/.ark?": "Ambient (ARK)",
    "/usr/sbin/xntps": "kenga3/LDP", "/dev/.kork": "Kork", "/etc/ld.so.hash": "Suckit",
    "/lib/.x": "Shitc", "/usr/lib/.fx": "Fuck`it", "/var/run/.tmp": "various",
    "/usr/share/.aPa": "Mithra", "/lib/libsh.so": "SHV4/SHV5", "/usr/lib/libsh": "SHV4/SHV5",
    "/etc/sh.conf": "SHV4", "/lib/security/.config": "Reptile", "/reptile": "Reptile",
    "/lib/udev/x.modules": "Diamorphine-like", "/usr/bin/.sshd": "fake sshd",
    "/etc/.cron.daily": "hidden cron", "/var/tmp/.ICE-unix": "XorDDoS-style", "/lib/libgcc4.so": "XorDDoS",
    "/usr/bin/kdevtmpfsi": "Kinsing", "/tmp/kdevtmpfsi": "Kinsing", "/tmp/kinsing": "Kinsing",
    "/etc/cron.hourly/gcc.sh": "XorDDoS", "/usr/lib/libgdi.so.0.8.2": "Skidmap",
    # macOS
    "/Library/LaunchDaemons/com.apple.periodic.plist": "fake Apple daemon",
    "/Users/Shared/.local/kextd": "macOS backdoor", "/Library/Application Support/JavaW": "macOS adware/backdoor",
    "/private/tmp/.logs": "macOS stealer staging",
}
SECURITY_DOMAINS = re.compile(r"(^|\.)(microsoft|windowsupdate|apple|icloud|google|googleapis|mozilla|clamav|"
                              r"crowdstrike|sentinelone|cylance|sophos|kaspersky|eset|avast|malwarebytes|"
                              r"virustotal|github|pypi|falconcore)\.(com|org|net|io)$", re.I)
TEMP_DIRS = ["/tmp", "/var/tmp", "/dev/shm", "/private/tmp", "/private/var/tmp"]
DEV_ALLOWED = re.compile(r"^/dev/(shm|mqueue|hugepages|\.udev|\.lxc|\.mdadm|\.initramfs|\.blkid|xen|cpuset|pts|"
                         r"\.systemd|char|block|disk|fd|input|net|snd|bus|dri|v4l|vfio)(/|$)|^/dev/\.lxd-mounts|^/dev/core$")


def _f(rule, severity, title, key, **details):
    return Finding("file", rule, severity, title, key, {"category": "rootcheck", **details})


def check_known_files(exists=os.path.exists):
    out = []
    for path, name in KNOWN_FILES.items():
        hits = glob.glob(path) if "?" in path else ([path] if exists(path) else [])
        for p in hits:
            out.append(_f("rootcheck.known_file", "critical", f"Known rootkit/backdoor file present: {p} ({name})",
                          f"rootcheck.known_file:{p}", path=p, family=name))
    return out


def check_ld_preload(path="/etc/ld.so.preload"):
    try:
        with open(path, errors="replace") as f:
            libs = [l.strip() for l in f if l.strip() and not l.strip().startswith("#")]
    except OSError:
        return []
    if not libs:
        return []
    return [_f("rootcheck.ld_preload", "high", f"{path} preloads {', '.join(libs[:3])} into every program",
               f"rootcheck.ld_preload:{','.join(libs)}", path=path, libraries=libs)]


def check_uid0(path="/etc/passwd"):
    out = []
    try:
        with open(path, errors="replace") as f:
            for line in f:
                parts = line.strip().split(":")
                if len(parts) > 3 and parts[2] == "0" and parts[0] not in ("root", "toor"):
                    out.append(_f("rootcheck.uid0", "critical", f"Account {parts[0]} has UID 0 (root)",
                                  f"rootcheck.uid0:{parts[0]}", user=parts[0]))
    except OSError:
        pass
    return out


def check_hidden_processes(proc="/proc", pid_max=None):
    """Linux: PIDs that exist (kill(pid, 0) works) but are missing from /proc."""
    if not os.path.isdir(proc):
        return []
    try:
        listed = {int(n) for n in os.listdir(proc) if n.isdigit()}
        pid_max = pid_max or int(open(os.path.join(proc, "sys/kernel/pid_max")).read())
    except (OSError, ValueError):
        return []
    hidden = []
    for pid in range(1, min(pid_max, 4194304) + 1):
        if pid in listed:
            continue
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            continue
        except PermissionError:
            pass  # exists but owned by someone else
        except OSError:
            continue
        # threads are not listed in /proc but are reachable at /proc/<tid>
        if os.path.exists(os.path.join(proc, str(pid))):
            continue
        # re-check: a process that just started is a race, not a rootkit
        try:
            listed_now = {int(n) for n in os.listdir(proc) if n.isdigit()}
        except OSError:
            listed_now = set()
        if pid not in listed_now:
            hidden.append(pid)
    return [_f("rootcheck.hidden_process", "high", f"Process {pid} is running but hidden from /proc",
               f"rootcheck.hidden_process:{pid}", pid=pid) for pid in hidden[:20]]


def check_promiscuous(net="/sys/class/net"):
    out = []
    for d in glob.glob(os.path.join(net, "*")):
        try:
            flags = int(open(os.path.join(d, "flags")).read().strip(), 16)
        except (OSError, ValueError):
            continue
        name = os.path.basename(d)
        if flags & 0x100 and not re.match(r"^(docker|br-|veth|virbr|cni|flannel|cali|vnet|tap|tun|lxc)", name):
            out.append(_f("rootcheck.promiscuous", "medium", f"Network interface {name} is in promiscuous mode (packet capture)",
                          f"rootcheck.promiscuous:{name}", interface=name))
    return out


def check_dev_files(dev="/dev"):
    out = []
    for dirpath, dirnames, filenames in os.walk(dev, onerror=lambda e: None):
        if DEV_ALLOWED.search(dirpath):
            dirnames[:] = []
            continue
        for n in filenames:
            p = os.path.join(dirpath, n)
            if DEV_ALLOWED.search(p):
                continue
            try:
                st = os.lstat(p)
            except OSError:
                continue
            if stat.S_ISREG(st.st_mode) and st.st_size > 0:
                out.append(_f("rootcheck.dev_file", "high", f"Regular file hidden in /dev: {p}", f"rootcheck.dev_file:{p}",
                              path=p, size=st.st_size))
    return out[:20]


def check_suid_tmp(dirs=TEMP_DIRS):
    out = []
    for d in dirs:
        for dirpath, dirnames, filenames in os.walk(d, onerror=lambda e: None):
            for n in filenames:
                p = os.path.join(dirpath, n)
                try:
                    st = os.lstat(p)
                except OSError:
                    continue
                if stat.S_ISREG(st.st_mode) and st.st_mode & (stat.S_ISUID | stat.S_ISGID):
                    out.append(_f("rootcheck.suid_tmp", "high", f"Set-uid/set-gid program in a temp folder: {p}",
                                  f"rootcheck.suid_tmp:{p}", path=p, mode=oct(st.st_mode)))
    return out[:20]


def check_world_writable(root="/etc"):
    out = []
    for dirpath, dirnames, filenames in os.walk(root, onerror=lambda e: None):
        for n in filenames:
            p = os.path.join(dirpath, n)
            try:
                st = os.lstat(p)
            except OSError:
                continue
            if stat.S_ISREG(st.st_mode) and st.st_mode & 0o002:
                out.append(_f("rootcheck.world_writable", "medium", f"World-writable file in {root}: {p}",
                              f"rootcheck.world_writable:{p}", path=p, mode=oct(stat.S_IMODE(st.st_mode))))
    return out[:20]


def check_hosts_file(path):
    out = []
    try:
        with open(path, errors="replace") as f:
            lines = f.read().splitlines()
    except OSError:
        return out
    inside = False
    for line in lines:
        s = line.strip()
        if s.startswith("# >>> falconcore sinkhole"):
            inside = True
        elif s.startswith("# <<< falconcore sinkhole"):
            inside = False
        if inside or not s or s.startswith("#"):
            continue
        parts = s.split()
        ip, names = parts[0], parts[1:]
        if ip in ("0.0.0.0", "127.0.0.1", "::", "::1"):
            continue  # blocking a domain is a choice, not a hijack
        for n in names:
            if SECURITY_DOMAINS.search(n):
                out.append(_f("rootcheck.hosts_hijack", "high", f"Hosts file redirects {n} to {ip}",
                              f"rootcheck.hosts_hijack:{n}:{ip}", domain=n, address=ip, path=path))
    return out


def check_dyld_insert():
    try:
        p = subprocess.run(["launchctl", "getenv", "DYLD_INSERT_LIBRARIES"], capture_output=True, text=True,
                           timeout=5, stdin=subprocess.DEVNULL)
        val = p.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return []
    if not val:
        return []
    return [_f("rootcheck.dyld_insert", "high", f"launchd injects {val} into every app (DYLD_INSERT_LIBRARIES)",
               f"rootcheck.dyld_insert:{val}", libraries=val)]


def run_all(system=None):
    """Returns (findings, scan-run record)."""
    system = system or platform.system()
    started = time.time()
    checks = []
    if system in ("Linux", "Darwin"):
        checks += [check_known_files, check_uid0, check_suid_tmp, check_world_writable if system == "Linux" else None]
        checks.append(lambda: check_hosts_file("/etc/hosts"))
    if system == "Linux":
        checks += [check_ld_preload, check_hidden_processes, check_promiscuous, check_dev_files]
    if system == "Darwin":
        checks += [check_dyld_insert]
    if system == "Windows":
        checks.append(lambda: check_hosts_file(os.path.join(os.environ.get("SystemRoot", r"C:\Windows"),
                                                            r"System32\drivers\etc\hosts")))
    findings, errors, ran = [], [], 0
    for c in checks:
        if c is None:
            continue
        ran += 1
        try:
            findings += c()
        except Exception as e:
            errors.append(f"{getattr(c, '__name__', 'check')}: {e}"[:120])
    rec = {"kind": "rootcheck", "trigger": "scheduled", "startedAt": started, "finishedAt": time.time(),
           "engine": "rootcheck", "scanned": ran, "detections": len(findings),
           "error": "; ".join(errors)[:300] or None}
    return findings, rec
