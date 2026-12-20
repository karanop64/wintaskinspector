"""
Windows Process & Running File Inspector (pure Python stdlib + Win32 ctypes).
Enumerates running processes, extracts paths, memory, file version info,
Authenticode signatures, SHA-256 hashes, and classifies them into:
- windows: Verified Windows OS / Microsoft system programs
- third_party: Normal third-party / user applications
- suspicious: Processes with heuristic risk indicators
"""

import ctypes
import hashlib
import os
import shutil
import signal
import subprocess
import sys
import time
from typing import Any, Dict, List, Optional, Tuple

import threat_detector as td

IS_WINDOWS = sys.platform == "win32"
IS_LINUX = sys.platform.startswith("linux")

if IS_WINDOWS:
    from ctypes import wintypes
    # Win32 Constants
    TH32CS_SNAPPROCESS = 0x00000002
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    PROCESS_VM_READ = 0x0010
    PROCESS_TERMINATE = 0x0001
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    MAX_PATH = 260
else:
    wintypes = None  # type: ignore

# Known core Windows process names (lowercase)
CORE_WINDOWS_PROCESSES = {
    "system",
    "system idle process",
    "registry",
    "memory compression",
    "secure system",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "lsm.exe",
    "winlogon.exe",
    "svchost.exe",
    "dwm.exe",
    "fontdrvhost.exe",
    "sihost.exe",
    "taskhostw.exe",
    "explorer.exe",
    "ctfmon.exe",
    "conhost.exe",
    "dllhost.exe",
    "rundll32.exe",
    "spoolsv.exe",
    "wmiprvse.exe",
    "searchindexer.exe",
    "searchhost.exe",
    "searchapp.exe",
    "startmenuexperiencehost.exe",
    "shellexperiencehost.exe",
    "runtimebroker.exe",
    "applicationframehost.exe",
    "systemsettings.exe",
    "textinputhost.exe",
    "smartscreen.exe",
    "securityhealthservice.exe",
    "securityhealthsystray.exe",
    "msmpeng.exe",
    "nissrv.exe",
    "audiodg.exe",
    "dashost.exe",
    "wlanext.exe",
    "msiexec.exe",
    "trustedinstaller.exe",
    "tiworker.exe",
    "taskmgr.exe",
    "mmc.exe",
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "vmmem",
    "vmmemwsl",
    "wslservice.exe",
    "aggregatorhost.exe",
    "compattelrunner.exe",
    "musnotification.exe",
    "usoclient.exe",
    "wuauclt.exe",
    "sppsvc.exe",
    "vssvc.exe",
    "werfault.exe",
    "wermgr.exe",
    "consent.exe",
    "userinit.exe",
    "logonui.exe",
}

# Critical OS processes that should NEVER be killed casually (can crash Windows)
CRITICAL_PROTECTED_PROCESSES = {
    "system",
    "system idle process",
    "registry",
    "memory compression",
    "secure system",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "winlogon.exe",
    "dwm.exe",
}

# Windows system process names that malware often masquerades as
MASQUERADE_TARGETS = {
    "svchost.exe",
    "csrss.exe",
    "smss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "winlogon.exe",
    "explorer.exe",
    "taskhostw.exe",
    "dwm.exe",
    "spoolsv.exe",
    "rundll32.exe",
    "dllhost.exe",
    "conhost.exe",
    "runtimebroker.exe",
}

if IS_WINDOWS:
    class PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("cntUsage", wintypes.DWORD),
            ("th32ProcessID", wintypes.DWORD),
            ("th32DefaultHeapID", ctypes.POINTER(ctypes.c_ulong)),
            ("th32ModuleID", wintypes.DWORD),
            ("cntThreads", wintypes.DWORD),
            ("th32ParentProcessID", wintypes.DWORD),
            ("pcPriClassBase", ctypes.c_long),
            ("dwFlags", wintypes.DWORD),
            ("szExeFile", wintypes.WCHAR * MAX_PATH),
        ]

    class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
        _fields_ = [
            ("cb", wintypes.DWORD),
            ("PageFaultCount", wintypes.DWORD),
            ("PeakWorkingSetSize", ctypes.c_size_t),
            ("WorkingSetSize", ctypes.c_size_t),
            ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
            ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
            ("PagefileUsage", ctypes.c_size_t),
            ("PeakPagefileUsage", ctypes.c_size_t),
        ]

    class SHFILEOPSTRUCTW(ctypes.Structure):
        _fields_ = [
            ("hwnd", wintypes.HWND),
            ("wFunc", wintypes.UINT),
            ("pFrom", wintypes.LPCWSTR),
            ("pTo", wintypes.LPCWSTR),
            ("fFlags", ctypes.c_uint16),
            ("fAnyOperationsAborted", wintypes.BOOL),
            ("hNameMappings", ctypes.c_void_p),
            ("lpszProgressTitle", wintypes.LPCWSTR),
        ]

    kernel32 = ctypes.windll.kernel32
    psapi = ctypes.windll.psapi
    version_dll = ctypes.windll.version
    shell32 = ctypes.windll.shell32
else:
    kernel32 = psapi = version_dll = shell32 = None  # type: ignore

# Caches for expensive per-file operations
_version_cache: Dict[str, Dict[str, str]] = {}
_hash_cache: Dict[str, str] = {}
_sig_cache: Dict[str, Dict[str, str]] = {}


def is_admin() -> bool:
    """Return True if the current process has Administrator / root privileges."""
    if IS_WINDOWS:
        try:
            return bool(shell32.IsUserAnAdmin())
        except Exception:
            return False
    try:
        return os.geteuid() == 0
    except Exception:
        return False


def _get_process_path(handle: int) -> str:
    """Query full executable image path for an open process handle."""
    buf_len = wintypes.DWORD(1024)
    buf = ctypes.create_unicode_buffer(1024)
    if kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(buf_len)):
        return buf.value
    return ""


def _get_process_memory_mb(handle: int) -> float:
    """Return WorkingSetSize in MB."""
    pmc = PROCESS_MEMORY_COUNTERS()
    pmc.cb = ctypes.sizeof(PROCESS_MEMORY_COUNTERS)
    if psapi.GetProcessMemoryInfo(handle, ctypes.byref(pmc), pmc.cb):
        return round(pmc.WorkingSetSize / (1024 * 1024), 2)
    return 0.0


def get_file_version_info(path: str) -> Dict[str, str]:
    """Read CompanyName and FileDescription from a Windows PE file (empty on Linux)."""
    if not IS_WINDOWS or not path or not os.path.isfile(path):
        return {"company": "", "description": ""}
    norm = path.lower()
    if norm in _version_cache:
        return _version_cache[norm]

    info = {"company": "", "description": ""}
    try:
        handle = wintypes.DWORD(0)
        size = version_dll.GetFileVersionInfoSizeW(path, ctypes.byref(handle))
        if size:
            buf = ctypes.create_string_buffer(size)
            if version_dll.GetFileVersionInfoW(path, 0, size, buf):
                # Query translation table
                trans_ptr = ctypes.c_void_p()
                trans_len = wintypes.UINT(0)
                lang_codepage = "040904b0"
                if version_dll.VerQueryValueW(
                    buf, "\\VarFileInfo\\Translation", ctypes.byref(trans_ptr), ctypes.byref(trans_len)
                ) and trans_len.value >= 4:
                    lang, cp = ctypes.cast(trans_ptr, ctypes.POINTER(ctypes.c_uint16 * 2)).contents
                    lang_codepage = f"{lang:04x}{cp:04x}"

                for key, field in [("CompanyName", "company"), ("FileDescription", "description")]:
                    val_ptr = ctypes.c_void_p()
                    val_len = wintypes.UINT(0)
                    sub_block = f"\\StringFileInfo\\{lang_codepage}\\{key}"
                    if version_dll.VerQueryValueW(
                        buf, sub_block, ctypes.byref(val_ptr), ctypes.byref(val_len)
                    ) and val_len.value > 0:
                        info[field] = ctypes.wstring_at(val_ptr).strip()
    except Exception:
        pass

    _version_cache[norm] = info
    return info


def get_file_sha256(path: str) -> str:
    """Compute SHA-256 hash of an executable file (cached)."""
    if not path or not os.path.isfile(path):
        return ""
    norm = path.lower()
    if norm in _hash_cache:
        return _hash_cache[norm]
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        digest = h.hexdigest()
        _hash_cache[norm] = digest
        return digest
    except Exception:
        return ""


def check_authenticode_signature(path: str) -> Dict[str, str]:
    """
    Verify Authenticode digital signature using PowerShell Get-AuthenticodeSignature.
    On Linux, returns N/A.
    """
    if not IS_WINDOWS:
        return {"status": "N/A (Linux ELF)", "signer": ""}
    if not path or not os.path.isfile(path):
        return {"status": "Unavailable", "signer": ""}
    norm = path.lower()
    if norm in _sig_cache:
        return _sig_cache[norm]

    result = {"status": "Unknown", "signer": ""}
    try:
        escaped = path.replace("'", "''")
        ps_cmd = (
            f"$s = Get-AuthenticodeSignature -LiteralPath '{escaped}'; "
            "$subj = if ($s.SignerCertificate) { $s.SignerCertificate.Subject } else { '' }; "
            "Write-Output ($s.Status.ToString() + '|' + $subj)"
        )
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            timeout=6,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if proc.returncode == 0 and "|" in proc.stdout:
            status_str, signer_str = proc.stdout.strip().split("|", 1)
            result = {"status": status_str.strip(), "signer": signer_str.strip()}
    except Exception:
        pass

    _sig_cache[norm] = result
    return result


def is_windows_path(path: str) -> bool:
    """Check if the executable resides in standard OS system directories (Windows or Linux)."""
    if not path:
        return False
    if not IS_WINDOWS:
        norm = os.path.normpath(path)
        linux_sys_prefixes = (
            "/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/",
            "/lib/", "/lib64/", "/usr/lib/", "/usr/lib64/",
            "/usr/libexec/", "/boot/",
        )
        return norm.startswith(linux_sys_prefixes)
    norm = os.path.normpath(path).lower()
    win_dir = os.path.normpath(os.environ.get("WINDIR", r"C:\Windows")).lower()
    program_files_windows_apps = os.path.normpath(
        os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "WindowsApps")
    ).lower()

    if norm == win_dir or norm.startswith(win_dir + os.sep):
        # Exclude Temp inside C:\Windows\Temp if anything ever runs there
        win_temp = os.path.join(win_dir, "temp")
        if norm.startswith(win_temp + os.sep):
            return False
        return True
    if norm.startswith(program_files_windows_apps + os.sep):
        return True
    return False


def classify_process(
    name: str, path: str, company: str, description: str, pid: int
) -> Tuple[str, List[str]]:
    """
    Classify process into ('windows', 'third_party', 'suspicious')
    and return list of human-readable classification/risk reasons.
    """
    lname = (name or "").lower()
    lpath = (path or "").lower()
    lcompany = (company or "").lower()
    reasons: List[str] = []
    risk_score = 0

    # 1. Kernel / Protected core processes without readable path
    if pid in (0, 4) or (lname in CORE_WINDOWS_PROCESSES and not path):
        reasons.append("Core Windows OS / protected system process")
        return "windows", reasons

    # 2. Check for masquerading (Windows system filename running outside C:\Windows)
    if lname in MASQUERADE_TARGETS and path and not is_windows_path(path):
        risk_score += 80
        reasons.append(
            f"Masquerade alert: '{name}' is a Windows system name running outside C:\\Windows"
        )

    # 3. Check for high-risk execution directories
    suspicious_dirs = [
        "\\appdata\\local\\temp\\",
        "\\windows\\temp\\",
        "\\users\\public\\",
        "\\$recycle.bin\\",
        "\\downloads\\",
        "\\temp\\",
    ]
    if lpath and any(d in lpath for d in suspicious_dirs):
        risk_score += 50
        reasons.append("Running from a temporary, Downloads, or Public folder")

    # 4. Double extension check (e.g., invoice.pdf.exe)
    if lname.count(".") >= 2 and any(
        ext in lname for ext in [".pdf.exe", ".doc.exe", ".docx.exe", ".jpg.exe", ".txt.exe", ".zip.exe"]
    ):
        risk_score += 70
        reasons.append("Suspicious double file extension")

    # 5. Missing metadata outside Windows
    if path and not is_windows_path(path) and not company and not description:
        risk_score += 25
        reasons.append("Missing Publisher/Company and File Description metadata")

    # Decide category
    if risk_score >= 50:
        return "suspicious", reasons

    # Windows OS classification
    if is_windows_path(path):
        if "microsoft" in lcompany or lname in CORE_WINDOWS_PROCESSES or "\\system32\\" in lpath or "\\syswow64\\" in lpath or "\\systemapps\\" in lpath or "\\windowsapps\\" in lpath:
            reasons.append("Located in Windows OS directory" + (" (Microsoft)" if "microsoft" in lcompany else ""))
            return "windows", reasons

    # Microsoft-signed / Microsoft-published tools outside C:\Windows (e.g. VS Code, Edge, Defender updates)
    # Keep them in third_party unless they are in C:\Windows, so "Windows-provided OS programs" stays clean,
    # while noting Microsoft as publisher.
    if reasons:
        # Low-risk note (e.g. missing metadata) -> still third_party unless >=50, or flag if user wants
        return "suspicious" if risk_score >= 35 else "third_party", reasons

    reasons.append("Standard user or third-party application")
    return "third_party", reasons


def _list_processes_linux(deep_scan: bool = False) -> List[Dict[str, Any]]:
    """Enumerate all running processes on Linux via /proc."""
    raw_entries: List[Dict[str, Any]] = []
    pid_to_name: Dict[int, str] = {}

    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        pid = int(entry)
        status_path = f"/proc/{pid}/status"
        name = ""
        ppid = 0
        threads = 1
        rss_kb = 0
        try:
            with open(status_path, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    if line.startswith("Name:"):
                        name = line.split(":", 1)[1].strip()
                    elif line.startswith("PPid:"):
                        ppid = int(line.split(":", 1)[1].strip() or 0)
                    elif line.startswith("Threads:"):
                        threads = int(line.split(":", 1)[1].strip() or 1)
                    elif line.startswith("VmRSS:"):
                        val = line.split(":", 1)[1].strip().split()[0]
                        rss_kb = int(val)
        except Exception:
            continue

        if not name:
            continue

        path = ""
        access_denied = False
        is_deleted = False
        try:
            exe_link = os.readlink(f"/proc/{pid}/exe")
            if exe_link.endswith(" (deleted)"):
                is_deleted = True
                path = exe_link[:-10]
            else:
                path = exe_link
        except PermissionError:
            access_denied = True
        except Exception:
            pass

        pid_to_name[pid] = name
        raw_entries.append({
            "pid": pid,
            "ppid": ppid,
            "name": name,
            "threads": threads,
            "memory_mb": round(rss_kb / 1024, 2),
            "path": path,
            "access_denied": access_denied,
            "is_deleted": is_deleted,
        })

    net_map = td.get_network_connections_by_pid()
    processes: List[Dict[str, Any]] = []
    self_pid = os.getpid()

    for item in raw_entries:
        pid = item["pid"]
        ppid = item["ppid"]
        name = item["name"]
        path = item["path"]
        parent_name = pid_to_name.get(ppid, "")
        is_sys = is_windows_path(path) or pid in (1, 2) or ppid == 2
        net_conns = net_map.get(pid, [])

        if pid == self_pid:
            category = "third_party"
            risk_score = 0
            severity = "clean"
            reasons = ["WinTask Inspector (this running application)"]
            max_entropy = 0.0
        else:
            threat = td.evaluate_threat(
                pid=pid,
                name=name,
                path=path,
                company="Linux OS" if is_sys else "",
                description="Kernel thread" if (pid in (1, 2) or ppid == 2) else "",
                is_win_path=is_sys,
                parent_name=parent_name,
                net_conns=net_conns,
                sig_status="",
                deep_pe=deep_scan,
                is_deleted_exe=item["is_deleted"],
            )
            risk_score = threat["risk_score"]
            severity = threat["severity"]
            max_entropy = threat["max_entropy"]
            reasons = threat["findings"]
            if risk_score >= 40:
                category = "suspicious"
            elif is_sys:
                category = "windows"
            else:
                category = "third_party"

        is_protected = (pid == self_pid) or pid in (1, 2) or ppid == 2
        can_delete = (pid != self_pid) and bool(path) and os.path.isfile(path) and not is_sys

        processes.append({
            "pid": pid,
            "ppid": ppid,
            "parent_name": parent_name,
            "name": name,
            "path": path,
            "memory_mb": item["memory_mb"],
            "threads": item["threads"],
            "company": "Linux OS" if is_sys else "",
            "description": "Deleted binary in memory" if item["is_deleted"] else "",
            "category": category,
            "reasons": reasons,
            "risk_score": risk_score,
            "severity": severity,
            "max_entropy": max_entropy,
            "net_count": len(net_conns),
            "is_protected": is_protected,
            "can_delete": can_delete,
            "access_denied": item["access_denied"],
        })

    order = {"suspicious": 0, "third_party": 1, "windows": 2}
    processes.sort(
        key=lambda p: (
            order.get(p["category"], 3),
            -p["risk_score"],
            -p["memory_mb"],
            p["name"].lower(),
        )
    )
    return processes


def list_processes(deep_scan: bool = False) -> List[Dict[str, Any]]:
    """Enumerate all running processes on Windows (Win32) or Linux (/proc)."""
    if not IS_WINDOWS:
        return _list_processes_linux(deep_scan=deep_scan)
    raw_entries: List[Dict[str, Any]] = []
    pid_to_name: Dict[int, str] = {}
    snapshot = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snapshot == INVALID_HANDLE_VALUE:
        raise RuntimeError("Failed to create process snapshot via CreateToolhelp32Snapshot.")

    try:
        entry = PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)

        if not kernel32.Process32FirstW(snapshot, ctypes.byref(entry)):
            return []

        while True:
            pid = int(entry.th32ProcessID)
            ppid = int(entry.th32ParentProcessID)
            name = entry.szExeFile
            threads = int(entry.cntThreads)
            pid_to_name[pid] = name
            raw_entries.append({"pid": pid, "ppid": ppid, "name": name, "threads": threads})

            if not kernel32.Process32NextW(snapshot, ctypes.byref(entry)):
                break
    finally:
        kernel32.CloseHandle(snapshot)

    net_map = td.get_network_connections_by_pid()
    processes: List[Dict[str, Any]] = []
    self_pid = os.getpid()
    self_ppid = os.getppid()
    self_exe_name = os.path.basename(sys.executable).lower()

    for item in raw_entries:
        pid = item["pid"]
        ppid = item["ppid"]
        name = item["name"]
        threads = item["threads"]
        parent_name = pid_to_name.get(ppid, "")

        path = ""
        memory_mb = 0.0
        access_denied = False

        if pid not in (0, 4):
            h_proc = kernel32.OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, False, pid
            )
            if not h_proc:
                h_proc = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)

            if h_proc:
                try:
                    path = _get_process_path(h_proc)
                    memory_mb = _get_process_memory_mb(h_proc)
                finally:
                    kernel32.CloseHandle(h_proc)
            else:
                access_denied = True

        ver = get_file_version_info(path) if path else {"company": "", "description": ""}
        category, base_reasons = classify_process(
            name=name,
            path=path,
            company=ver["company"],
            description=ver["description"],
            pid=pid,
        )

        win_path = is_windows_path(path) if path else False
        net_conns = net_map.get(pid, [])
        sig_cached = _sig_cache.get(path.lower(), {}).get("status", "") if path else ""

        is_self_app = (pid == self_pid) or (
            getattr(sys, "frozen", False) and pid == self_ppid and name.lower() == self_exe_name
        )

        if is_self_app:
            category = "third_party"
            risk_score = 0
            severity = "clean"
            merged_reasons = ["WinTask Inspector (this running application)"]
            max_entropy = 0.0
        else:
            threat = td.evaluate_threat(
                pid=pid,
                name=name,
                path=path,
                company=ver["company"],
                description=ver["description"],
                is_win_path=win_path,
                parent_name=parent_name,
                net_conns=net_conns,
                sig_status=sig_cached,
                deep_pe=deep_scan,
            )

            risk_score = threat["risk_score"]
            severity = threat["severity"]
            max_entropy = threat["max_entropy"]
            # Merge unique findings/reasons
            merged_reasons = list(dict.fromkeys(threat["findings"] + base_reasons))
            if risk_score >= 40 and category != "windows":
                category = "suspicious"
            elif risk_score >= 60:
                # Even if located in C:\Windows, a very high score (e.g. invalid signature / parent anomaly) flags it
                category = "suspicious"

        lname = name.lower()
        is_protected = is_self_app or pid in (0, 4) or (
            lname in CRITICAL_PROTECTED_PROCESSES and (not path or win_path)
        )
        can_delete = (not is_self_app) and bool(path) and os.path.isfile(path) and not win_path

        processes.append(
            {
                "pid": pid,
                "ppid": ppid,
                "parent_name": parent_name,
                "name": name,
                "path": path,
                "memory_mb": memory_mb,
                "threads": threads,
                "company": ver["company"],
                "description": ver["description"],
                "category": category,  # 'windows' | 'third_party' | 'suspicious'
                "reasons": merged_reasons,
                "risk_score": risk_score,
                "severity": severity,
                "max_entropy": max_entropy,
                "net_count": len(net_conns),
                "is_protected": is_protected,
                "can_delete": can_delete,
                "access_denied": access_denied,
            }
        )

    # Sort suspicious / highest risk first, then by memory descending
    order = {"suspicious": 0, "third_party": 1, "windows": 2}
    processes.sort(
        key=lambda p: (
            order.get(p["category"], 3),
            -p["risk_score"],
            -p["memory_mb"],
            p["name"].lower(),
        )
    )
    return processes


def get_process_details(pid: int, path: str = "") -> Dict[str, Any]:
    """Fetch deeper details (SHA-256 hash, signature, PE/ELF analysis, network connections)."""
    resolved_path = path
    if IS_WINDOWS and not resolved_path and pid not in (0, 4):
        h_proc = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if h_proc:
            try:
                resolved_path = _get_process_path(h_proc)
            finally:
                kernel32.CloseHandle(h_proc)
    elif not IS_WINDOWS and not resolved_path:
        try:
            resolved_path = os.readlink(f"/proc/{pid}/exe").removesuffix(" (deleted)")
        except Exception:
            pass

    sha256 = get_file_sha256(resolved_path) if resolved_path else ""
    sig = check_authenticode_signature(resolved_path) if resolved_path else {"status": "Unavailable", "signer": ""}
    pe_info = td.analyze_binary_file(resolved_path, scan_indicators=True) if resolved_path else {}
    net_conns = td.get_network_connections_by_pid().get(pid, [])
    file_size_kb = 0.0
    if resolved_path and os.path.isfile(resolved_path):
        try:
            file_size_kb = round(os.path.getsize(resolved_path) / 1024, 1)
        except Exception:
            pass

    return {
        "pid": pid,
        "path": resolved_path,
        "sha256": sha256,
        "signature_status": sig["status"],
        "signer": sig["signer"],
        "file_size_kb": file_size_kb,
        "pe_analysis": pe_info,
        "net_connections": net_conns,
    }


def stop_process(pid: int, force: bool = False) -> Tuple[bool, str]:
    """Terminate a running process by PID."""
    if pid in (0, 4):
        return False, "Cannot terminate core Windows Kernel/Idle process."

    # Check process name & protection
    procs = [p for p in list_processes() if p["pid"] == pid]
    if not procs:
        return False, f"Process PID {pid} is no longer running."

    proc = procs[0]
    if proc["is_protected"] and not force:
        return (
            False,
            f"'{proc['name']}' (PID {pid}) is a critical Windows system process. Terminating it can crash or freeze your PC.",
        )

    if not IS_WINDOWS:
        sig_to_send = signal.SIGKILL if force else signal.SIGTERM
        try:
            os.kill(pid, sig_to_send)
            return True, f"Sent {'SIGKILL' if force else 'SIGTERM'} to '{proc['name']}' (PID {pid})."
        except PermissionError:
            return False, f"Permission denied stopping PID {pid} (try running with sudo/pkexec)."
        except Exception as e:
            return False, f"Failed to stop PID {pid}: {e}"

    # Try Win32 TerminateProcess
    h_proc = kernel32.OpenProcess(PROCESS_TERMINATE, False, pid)
    if h_proc:
        try:
            if kernel32.TerminateProcess(h_proc, 1):
                return True, f"Stopped '{proc['name']}' (PID {pid})."
        finally:
            kernel32.CloseHandle(h_proc)

    # Fallback to taskkill
    try:
        res = subprocess.run(
            ["taskkill", "/PID", str(pid), "/F"],
            capture_output=True,
            text=True,
            timeout=5,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if res.returncode == 0:
            return True, f"Stopped '{proc['name']}' (PID {pid}) via taskkill."
        err = (res.stderr or res.stdout).strip()
        return False, f"Failed to stop PID {pid}: {err or 'Access denied (try running as Administrator).'}"
    except Exception as e:
        return False, f"Failed to stop PID {pid}: {e}"


def _move_to_recycle_bin(path: str) -> Tuple[bool, str]:
    """Send a file to the Windows Recycle Bin or Linux Trash."""
    if not IS_WINDOWS:
        try:
            res = subprocess.run(["gio", "trash", path], capture_output=True, text=True, timeout=5)
            if res.returncode == 0:
                return True, f"Moved '{path}' to Trash."
        except Exception:
            pass
        try:
            trash_dir = os.path.join(os.path.expanduser("~"), ".local", "share", "Trash", "files")
            os.makedirs(trash_dir, exist_ok=True)
            dst = os.path.join(trash_dir, os.path.basename(path))
            if os.path.exists(dst):
                dst = f"{dst}.{int(time.time())}"
            shutil.move(path, dst)
            return True, f"Moved '{path}' to Trash."
        except Exception as e:
            return False, f"Failed to move '{path}' to Trash: {e}"

    FO_DELETE = 3
    FOF_ALLOWUNDO = 0x0040
    FOF_NOCONFIRMATION = 0x0010
    FOF_SILENT = 0x0004

    op = SHFILEOPSTRUCTW()
    op.hwnd = None
    op.wFunc = FO_DELETE
    op.pFrom = path + "\0\0"
    op.pTo = None
    op.fFlags = FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT
    op.fAnyOperationsAborted = False
    op.hNameMappings = None
    op.lpszProgressTitle = None

    ret = shell32.SHFileOperationW(ctypes.byref(op))
    if ret == 0 and not op.fAnyOperationsAborted:
        return True, f"Moved '{path}' to Recycle Bin."
    return False, f"SHFileOperationW failed with code {ret}."


def delete_running_program(pid: int, path: str, permanent: bool = False) -> Tuple[bool, str]:
    """
    Stop a running process (if still running) and delete its executable file.
    Blocks deleting files inside C:\\Windows or Program Files\\WindowsApps for safety.
    """
    if not path or not os.path.isfile(path):
        return False, "Executable file path does not exist or is inaccessible."

    if is_windows_path(path):
        return (
            False,
            f"Safety block: '{path}' is a Windows OS file and cannot be deleted.",
        )

    # Stop the process first if it's running so Windows releases the file lock
    running = [p for p in list_processes() if p["pid"] == pid]
    if running:
        ok, msg = stop_process(pid, force=False)
        if not ok:
            return False, f"Could not stop process before deleting file: {msg}"
        # Wait briefly for Windows to release the executable file handle
        for _ in range(10):
            time.sleep(0.2)
            try:
                with open(path, "ab"):
                    break
            except PermissionError:
                continue
            except Exception:
                break

    if permanent:
        try:
            os.remove(path)
            return True, f"Stopped process and permanently deleted '{path}'."
        except Exception as e:
            return False, f"Process stopped, but failed to delete '{path}': {e}"
    else:
        ok, msg = _move_to_recycle_bin(path)
        if ok:
            return True, f"Stopped process (PID {pid}) and moved '{path}' to Recycle Bin."
        return False, f"Process stopped, but failed to move file to Recycle Bin: {msg}"
