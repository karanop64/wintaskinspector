"""
Free High-End Suspicious Running File Detector (100% Free & Local + Free OSINT).
Combines:
- Pure-Python Windows PE header & section parser
- Shannon entropy & packer/obfuscation detection (UPX, VMProtect, Themida, RWX sections)
- Suspicious API/string indicator scanning (process injection, keylogging, encoded commands)
- Parent-child process anomaly & LOLBin detection
- Typosquatting / masquerading detection
- Active network connection correlation via netstat
- Free SHA-256 threat intel lookup (CIRCL Hashlookup + MalwareBazaar, no API key needed)
"""

from collections import Counter
import json
import math
import os
import re
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

# Known packer / obfuscator section names
PACKER_SECTION_NAMES = {
    "upx0", "upx1", "upx2", ".upx", ".aspack", ".adata", ".vmp0", ".vmp1", ".vmp2",
    ".themida", ".winlice", ".petite", ".neolit", ".nsp0", ".nsp1", ".enigma1",
    ".enigma2", "mew", ".packed", ".rlpack", ".yoda", ".mpress1", ".mpress2",
}

# Living-off-the-Land Binaries often abused in attacks
LOLBIN_NAMES = {
    "mshta.exe", "wscript.exe", "cscript.exe", "regsvr32.exe", "rundll32.exe",
    "certutil.exe", "bitsadmin.exe", "msbuild.exe", "installutil.exe",
    "cmstp.exe", "msiexec.exe", "powershell.exe", "pwsh.exe", "cmd.exe",
}

# Parent processes that should rarely spawn scripting/shell/LOLBin children
SUSPICIOUS_PARENTS = {
    "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe",
    "acrord32.exe", "acrobat.exe", "chrome.exe", "msedge.exe", "firefox.exe",
    "brave.exe", "opera.exe",
}

# Core Windows names used for masquerading / typosquatting checks
SYSTEM_TARGET_NAMES = {
    "svchost.exe", "csrss.exe", "smss.exe", "wininit.exe", "services.exe",
    "lsass.exe", "winlogon.exe", "explorer.exe", "taskhostw.exe", "dwm.exe",
    "spoolsv.exe", "rundll32.exe", "dllhost.exe", "conhost.exe", "runtimebroker.exe",
}

TYPOSQUAT_PATTERNS = {
    "svch0st.exe", "scvhost.exe", "svhost.exe", "svchosts.exe",
    "csrs.exe", "cssrs.exe", "lsas.exe", "lssas.exe", "isass.exe",
    "expl0rer.exe", "explorerr.exe", "winlog0n.exe", "taskh0stw.exe",
}

# High-signal API / script strings in binaries
SUSPICIOUS_INDICATORS = [
    (b"CreateRemoteThread", "Process injection API (CreateRemoteThread)", 15),
    (b"WriteProcessMemory", "Process memory write API (WriteProcessMemory)", 12),
    (b"VirtualAllocEx", "Remote memory allocation API (VirtualAllocEx)", 12),
    (b"SetWindowsHookEx", "Global hook / potential keylogger API (SetWindowsHookEx)", 12),
    (b"GetAsyncKeyState", "Keystroke polling API (GetAsyncKeyState)", 10),
    (b"URLDownloadToFile", "Silent file download API (URLDownloadToFile)", 12),
    (b"FromBase64String", "Embedded Base64 decoding indicator", 8),
    (b"-encodedcommand", "Encoded PowerShell command indicator", 15),
    (b"-enc ", "Encoded PowerShell flag indicator", 12),
]

_pe_cache: Dict[str, Dict[str, Any]] = {}
_netstat_cache: Tuple[float, Dict[int, List[Dict[str, str]]]] = (0.0, {})
_intel_cache: Dict[str, Dict[str, Any]] = {}


def shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy (0.0 - 8.0) of a byte sequence."""
    if not data:
        return 0.0
    length = len(data)
    counts = Counter(data)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 2)


def analyze_pe_file(path: str, scan_indicators: bool = True) -> Dict[str, Any]:
    """
    Parse Windows PE headers, compute section entropy, detect packers/RWX sections,
    and optionally scan for suspicious API/script indicators.
    """
    if not path or not os.path.isfile(path):
        return {"is_pe": False, "max_entropy": 0.0, "findings": []}

    norm = path.lower()
    if norm in _pe_cache and (not scan_indicators or _pe_cache[norm].get("scanned_indicators")):
        return _pe_cache[norm]

    result: Dict[str, Any] = {
        "is_pe": False,
        "max_entropy": 0.0,
        "packer_sections": [],
        "rwx_sections": [],
        "indicator_hits": [],
        "findings": [],
        "score_delta": 0,
        "scanned_indicators": scan_indicators,
    }

    try:
        file_size = os.path.getsize(path)
        with open(path, "rb") as f:
            dos_header = f.read(64)
            if len(dos_header) < 64 or dos_header[:2] != b"MZ":
                _pe_cache[norm] = result
                return result

            e_lfanew = struct.unpack("<I", dos_header[60:64])[0]
            if e_lfanew > file_size - 24:
                _pe_cache[norm] = result
                return result

            f.seek(e_lfanew)
            pe_sig = f.read(4)
            if pe_sig != b"PE\x00\x00":
                _pe_cache[norm] = result
                return result

            result["is_pe"] = True
            file_header = f.read(20)
            if len(file_header) < 20:
                _pe_cache[norm] = result
                return result

            _, num_sections, _, _, _, size_opt_header, _ = struct.unpack("<HHIIIHH", file_header)
            f.seek(size_opt_header, os.SEEK_CUR)

            max_ent = 0.0
            for _ in range(min(num_sections, 48)):
                sec_hdr = f.read(40)
                if len(sec_hdr) < 40:
                    break
                raw_name = sec_hdr[:8].split(b"\x00", 1)[0].decode("ascii", errors="ignore").strip()
                _, _, raw_size, raw_ptr, _, _, _, _, characteristics = struct.unpack(
                    "<IIIIIIHHI", sec_hdr[8:40]
                )

                lname = raw_name.lower()
                if lname in PACKER_SECTION_NAMES:
                    result["packer_sections"].append(raw_name)

                # IMAGE_SCN_MEM_EXECUTE (0x20000000) & IMAGE_SCN_MEM_WRITE (0x80000000)
                if (characteristics & 0x20000000) and (characteristics & 0x80000000):
                    result["rwx_sections"].append(raw_name or "<unnamed>")

                if raw_size > 0 and raw_ptr > 0 and raw_ptr < file_size:
                    cur = f.tell()
                    f.seek(raw_ptr)
                    sample = f.read(min(raw_size, 524288))
                    f.seek(cur)
                    ent = shannon_entropy(sample)
                    if ent > max_ent:
                        max_ent = ent

            result["max_entropy"] = max_ent

            if result["packer_sections"]:
                result["score_delta"] += 25
                result["findings"].append(
                    f"Packed/obfuscated PE section(s) detected: {', '.join(result['packer_sections'])}"
                )
            if result["rwx_sections"]:
                result["score_delta"] += 20
                result["findings"].append(
                    f"Writable + Executable (RWX) PE section(s): {', '.join(result['rwx_sections'])}"
                )
            if max_ent >= 7.2:
                result["score_delta"] += 22
                result["findings"].append(
                    f"High binary entropy ({max_ent}/8.0) — possible packed or encrypted payload"
                )

            if scan_indicators and file_size <= 25 * 1024 * 1024:
                f.seek(0)
                content = f.read()
                lower_content = content.lower()
                hits = 0
                for pattern, desc, pts in SUSPICIOUS_INDICATORS:
                    if pattern in content or pattern.lower() in lower_content:
                        result["indicator_hits"].append(desc)
                        result["findings"].append(desc)
                        result["score_delta"] += pts
                        hits += 1
                        if hits >= 4:
                            break
    except Exception:
        pass

    _pe_cache[norm] = result
    return result


def analyze_elf_file(path: str, scan_indicators: bool = True) -> Dict[str, Any]:
    """Analyze a Linux ELF binary for high entropy, UPX packing, and suspicious indicators."""
    if not path or not os.path.isfile(path):
        return {"is_pe": False, "is_elf": False, "max_entropy": 0.0, "findings": []}

    norm = path.lower()
    if norm in _pe_cache and (not scan_indicators or _pe_cache[norm].get("scanned_indicators")):
        return _pe_cache[norm]

    result: Dict[str, Any] = {
        "is_pe": False,
        "is_elf": False,
        "max_entropy": 0.0,
        "packer_sections": [],
        "rwx_sections": [],
        "indicator_hits": [],
        "findings": [],
        "score_delta": 0,
        "scanned_indicators": scan_indicators,
    }
    linux_indicators = [
        (b"/dev/tcp/", "Reverse shell /dev/tcp indicator", 25),
        (b"LD_PRELOAD", "LD_PRELOAD injection indicator", 18),
        (b"UPX!", "UPX packed ELF binary", 25),
        (b"ptrace", "Debugger/process trace API (ptrace)", 10),
    ]
    try:
        file_size = os.path.getsize(path)
        with open(path, "rb") as f:
            hdr = f.read(4)
            if hdr != b"\x7fELF":
                _pe_cache[norm] = result
                return result
            result["is_elf"] = True
            sample = f.read(min(file_size, 524288))
            ent = shannon_entropy(sample)
            result["max_entropy"] = ent
            if ent >= 7.2:
                result["score_delta"] += 22
                result["findings"].append(f"High ELF binary entropy ({ent}/8.0) — possible packed payload")
            if scan_indicators and file_size <= 25 * 1024 * 1024:
                f.seek(0)
                content = f.read()
                for pattern, desc, pts in linux_indicators:
                    if pattern in content:
                        result["indicator_hits"].append(desc)
                        result["findings"].append(desc)
                        result["score_delta"] += pts
    except Exception:
        pass

    _pe_cache[norm] = result
    return result


def analyze_binary_file(path: str, scan_indicators: bool = True) -> Dict[str, Any]:
    """Analyze a Windows PE or Linux ELF executable."""
    if not path or not os.path.isfile(path):
        return {"max_entropy": 0.0, "findings": [], "score_delta": 0}
    try:
        with open(path, "rb") as f:
            magic = f.read(4)
        if magic[:2] == b"MZ":
            return analyze_pe_file(path, scan_indicators=scan_indicators)
        if magic == b"\x7fELF":
            return analyze_elf_file(path, scan_indicators=scan_indicators)
    except Exception:
        pass
    return {"max_entropy": 0.0, "findings": [], "score_delta": 0}


def get_network_connections_by_pid(ttl: float = 3.0) -> Dict[int, List[Dict[str, str]]]:
    """Map PIDs to active TCP/UDP connections on Windows (`netstat -ano`) or Linux (`ss -tunap`)."""
    global _netstat_cache
    now = time.time()
    if now - _netstat_cache[0] < ttl:
        return _netstat_cache[1]

    mapping: Dict[int, List[Dict[str, str]]] = {}
    if sys.platform == "win32":
        try:
            res = subprocess.run(
                ["netstat", "-ano"],
                capture_output=True,
                text=True,
                timeout=4,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            if res.returncode == 0:
                for line in res.stdout.splitlines():
                    parts = line.split()
                    if len(parts) >= 4 and parts[0] in ("TCP", "UDP"):
                        proto = parts[0]
                        local_addr = parts[1]
                        if proto == "TCP" and len(parts) >= 5:
                            remote_addr = parts[2]
                            state = parts[3]
                            pid_str = parts[4]
                        else:
                            remote_addr = parts[2]
                            state = "LISTENING"
                            pid_str = parts[-1]
                        if pid_str.isdigit():
                            mapping.setdefault(int(pid_str), []).append(
                                {"proto": proto, "local": local_addr, "remote": remote_addr, "state": state}
                            )
        except Exception:
            pass
    else:
        try:
            res = subprocess.run(["ss", "-tunapH"], capture_output=True, text=True, timeout=4)
            if res.returncode == 0:
                for line in res.stdout.splitlines():
                    parts = line.split()
                    if len(parts) >= 6:
                        proto = parts[0].upper()
                        state = parts[1]
                        local_addr = parts[4]
                        remote_addr = parts[5]
                        m = re.search(r"pid=(\d+)", line)
                        if m:
                            mapping.setdefault(int(m.group(1)), []).append(
                                {"proto": proto, "local": local_addr, "remote": remote_addr, "state": state}
                            )
        except Exception:
            pass

    _netstat_cache = (now, mapping)
    return mapping


def severity_from_score(score: int) -> str:
    """Convert numeric 0-100 risk score to severity label."""
    if score >= 75:
        return "critical"
    if score >= 50:
        return "high"
    if score >= 25:
        return "medium"
    if score >= 10:
        return "low"
    return "clean"


def evaluate_threat(
    *,
    pid: int,
    name: str,
    path: str,
    company: str,
    description: str,
    is_win_path: bool,
    parent_name: str = "",
    net_conns: Optional[List[Dict[str, str]]] = None,
    sig_status: str = "",
    deep_pe: bool = False,
    is_deleted_exe: bool = False,
) -> Dict[str, Any]:
    """
    Compute a comprehensive 0-100 risk score and detailed findings for a running process.
    """
    is_windows_os = sys.platform == "win32"
    lname = (name or "").lower()
    lpath = (path or "").lower()
    lparent = (parent_name or "").lower()
    score = 0
    findings: List[str] = []

    if is_windows_os and (pid in (0, 4) or (not path and lname in SYSTEM_TARGET_NAMES)):
        return {
            "risk_score": 0,
            "severity": "clean",
            "findings": ["Core Windows kernel/protected process"],
            "max_entropy": 0.0,
        }
    if not is_windows_os and (pid in (1, 2) or (not path and description == "Kernel thread")):
        return {
            "risk_score": 0,
            "severity": "clean",
            "findings": ["Linux kernel / init process"],
            "max_entropy": 0.0,
        }

    # 0. Deleted executable still running in memory (Linux fileless indicator)
    if is_deleted_exe:
        score += 45
        findings.append("Executable was deleted from disk while still running in memory")

    # 1. Masquerading & Typosquatting (Windows)
    if is_windows_os:
        if lname in SYSTEM_TARGET_NAMES and path and not is_win_path:
            score += 75
            findings.append(f"Masquerading: '{name}' is a Windows system filename running outside C:\\Windows")
        elif lname in TYPOSQUAT_PATTERNS:
            score += 70
            findings.append(f"Typosquatting: '{name}' closely mimics a core Windows process name")

    # 2. High-risk execution locations (Windows + Linux)
    high_risk_dirs = [
        "\\appdata\\local\\temp\\",
        "\\windows\\temp\\",
        "\\users\\public\\",
        "\\$recycle.bin\\",
        "\\downloads\\",
        "\\temp\\",
        "/tmp/",
        "/var/tmp/",
        "/dev/shm/",
        "/downloads/",
    ]
    if lpath and any(d in lpath for d in high_risk_dirs):
        score += 40
        findings.append("Running from a high-risk directory (Temp, /tmp, /dev/shm, Downloads, or Public)")

    # 3. Double extensions
    if re.search(r"\.(pdf|doc|docx|xls|xlsx|jpg|png|txt|zip|rar)\.exe$", lname):
        score += 65
        findings.append("Suspicious double file extension (disguised executable)")

    # 4. Parent-child process anomaly
    if lparent in SUSPICIOUS_PARENTS and lname in LOLBIN_NAMES:
        score += 35
        findings.append(f"Suspicious parent-child chain: '{parent_name}' spawned '{name}'")

    # 5. Missing metadata outside Windows (Windows PE only)
    if is_windows_os and path and not is_win_path and not company and not description:
        score += 20
        findings.append("Missing Publisher/Company and File Description metadata")

    # 6. Digital signature checks (if provided)
    if sig_status:
        if sig_status in ("HashMismatch", "NotTrusted"):
            score += 60
            findings.append(f"Invalid or tampered digital signature ({sig_status})")
        elif sig_status == "NotSigned" and not is_win_path:
            score += 15
            findings.append("Executable is not digitally signed")

    # 7. Active outbound network connections on unsigned/unusual paths
    conns = net_conns or []
    established = [c for c in conns if c.get("state") in ("ESTABLISHED", "ESTAB")]
    if established and not is_win_path:
        if not company:
            score += 20
            findings.append(f"Unknown publisher with {len(established)} active network connection(s)")

    # 8. PE / ELF binary header & entropy analysis
    max_entropy = 0.0
    if path and (deep_pe or not is_win_path):
        bin_info = analyze_binary_file(path, scan_indicators=deep_pe)
        max_entropy = bin_info.get("max_entropy", 0.0)
        if bin_info.get("findings"):
            findings.extend(bin_info["findings"])
            score += int(bin_info.get("score_delta", 0))

    score = max(0, min(100, score))
    severity = severity_from_score(score)
    if not findings:
        findings.append(
            "Verified OS system directory" if is_win_path else "No suspicious indicators detected"
        )

    return {
        "risk_score": score,
        "severity": severity,
        "findings": findings,
        "max_entropy": max_entropy,
    }


def check_free_threat_intel(sha256: str) -> Dict[str, Any]:
    """
    Query 100% free public threat-intel APIs (no API key required) by SHA-256 hash:
    1. CIRCL Hashlookup (known-good software / NSRL database)
    2. MalwareBazaar by abuse.ch (known malware database)
    """
    if not sha256:
        return {"ok": False, "error": "No SHA-256 hash available."}
    h = sha256.lower().strip()
    if h in _intel_cache:
        return _intel_cache[h]

    result: Dict[str, Any] = {
        "ok": True,
        "sha256": h,
        "circl_status": "not_found",
        "circl_info": "",
        "malwarebazaar_status": "not_found",
        "malwarebazaar_info": "",
        "verdict": "unknown",
    }

    # 1. CIRCL Hashlookup (free, no key)
    try:
        req = urllib.request.Request(
            f"https://hashlookup.circl.lu/lookup/sha256/{h}",
            headers={"User-Agent": "WinTaskInspector/1.0", "Accept": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            if resp.status == 200:
                data = json.loads(resp.read().decode("utf-8"))
                result["circl_status"] = "known_good"
                fname = data.get("FileName") or data.get("ProductName") or "Known legitimate file"
                result["circl_info"] = str(fname)
                result["verdict"] = "known_good"
    except urllib.error.HTTPError as e:
        if e.code == 404:
            result["circl_status"] = "not_found"
        else:
            result["circl_status"] = f"error_{e.code}"
    except Exception:
        result["circl_status"] = "offline_or_blocked"

    # 2. MalwareBazaar (free, no key)
    try:
        payload = urllib.parse.urlencode({"query": "get_info", "hash": h}).encode("utf-8")
        req = urllib.request.Request(
            "https://mb-api.abuse.ch/api/v1/",
            data=payload,
            headers={"User-Agent": "WinTaskInspector/1.0"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            qstatus = data.get("query_status", "")
            if qstatus == "ok" and data.get("data"):
                sample = data["data"][0]
                sig = sample.get("signature") or "Malware"
                result["malwarebazaar_status"] = "malicious"
                result["malwarebazaar_info"] = f"Flagged as {sig}"
                result["verdict"] = "malicious"
            elif qstatus == "hash_not_found":
                result["malwarebazaar_status"] = "not_found"
            else:
                result["malwarebazaar_status"] = qstatus or "unknown"
    except Exception:
        result["malwarebazaar_status"] = "offline_or_blocked"

    _intel_cache[h] = result
    return result
