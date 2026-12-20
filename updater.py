"""
In-App Software Updater for WinTask Inspector.
Checks a remote or local update manifest (update.json), downloads only the
updated executable or patch archive, verifies SHA-256 if provided, and
applies the update in-place without running the full installer.
"""

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
import zipfile
from typing import Any, Callable, Dict, Optional, Tuple

CURRENT_VERSION = "1.0.1"
DEFAULT_MANIFEST_URL = ""


def _app_dir() -> str:
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.abspath(__file__))


def _bundled_manifest_path() -> str:
    base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base, "update.json")


def _config_path() -> str:
    local_cfg = os.path.join(_app_dir(), "update_config.json")
    if os.path.isfile(local_cfg):
        return local_cfg
    appdata_dir = os.path.join(
        os.environ.get("LOCALAPPDATA", os.path.expanduser("~")),
        "WinTaskInspector",
    )
    os.makedirs(appdata_dir, exist_ok=True)
    return os.path.join(appdata_dir, "update_config.json")


def get_manifest_url() -> str:
    # 1. Check for an update.json file placed next to the executable/script
    local_manifest = os.path.join(_app_dir(), "update.json")
    if os.path.isfile(local_manifest):
        return local_manifest

    # 1b. Check %LOCALAPPDATA%\WinTaskInspector\update.json
    appdata_manifest = os.path.join(
        os.environ.get("LOCALAPPDATA", os.path.expanduser("~")),
        "WinTaskInspector",
        "update.json",
    )
    if os.path.isfile(appdata_manifest):
        return appdata_manifest

    # 2. Check update_config.json if a non-placeholder URL was configured
    cfg_path = _config_path()
    if os.path.isfile(cfg_path):
        try:
            with open(cfg_path, "r", encoding="utf-8") as f:
                data = json.load(f)
                url = str(data.get("manifest_url", "")).strip()
                if url and "your-username" not in url:
                    return url
        except Exception:
            pass

    # 3. Fallback to bundled update.json
    bundled = _bundled_manifest_path()
    if os.path.isfile(bundled):
        return bundled
    return DEFAULT_MANIFEST_URL


def set_manifest_url(url: str) -> None:
    cfg_path = _config_path()
    data: Dict[str, Any] = {}
    if os.path.isfile(cfg_path):
        try:
            with open(cfg_path, "r", encoding="utf-8") as f:
                data = json.load(f)
        except Exception:
            data = {}
    data["manifest_url"] = url.strip()
    with open(cfg_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


def parse_version(ver: str) -> Tuple[int, ...]:
    """Parse version strings like '1.2.3' or 'v1.2.3' into integer tuples."""
    cleaned = (ver or "0").strip().lstrip("vV")
    parts = []
    for part in cleaned.split("."):
        digits = "".join(ch for ch in part if ch.isdigit())
        parts.append(int(digits) if digits else 0)
    return tuple(parts) or (0,)


def _read_url_bytes(url: str, timeout: int = 8) -> bytes:
    if os.path.isfile(url):
        with open(url, "rb") as f:
            return f.read()
    req = urllib.request.Request(
        url,
        headers={"User-Agent": f"WinTaskInspector/{CURRENT_VERSION}"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def check_for_update(manifest_url: str = "") -> Dict[str, Any]:
    """
    Fetch update manifest JSON and compare latest_version against CURRENT_VERSION.
    Expected manifest JSON keys:
      version: "1.0.1"
      download_url: "https://.../WinTaskInspector.exe" (or .zip patch)
      notes: "Bug fixes and improvements"
      sha256: "<optional hex digest>"
      package_type: "exe" | "zip" (optional, inferred from URL)
    """
    url = (manifest_url or get_manifest_url()).strip()
    if not url:
        return {
            "ok": True,
            "update_available": False,
            "current_version": CURRENT_VERSION,
            "latest_version": CURRENT_VERSION,
            "download_url": "",
            "notes": "",
            "sha256": "",
            "package_type": "exe",
        }

    try:
        raw = _read_url_bytes(url, timeout=8)
        manifest = json.loads(raw.decode("utf-8"))
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return {
                "ok": True,
                "update_available": False,
                "current_version": CURRENT_VERSION,
                "latest_version": CURRENT_VERSION,
                "download_url": "",
                "notes": "",
                "sha256": "",
                "package_type": "exe",
            }
        return {"ok": False, "update_available": False, "error": f"Update server returned HTTP {e.code}."}
    except Exception as e:
        return {"ok": False, "update_available": False, "error": f"Could not reach update source: {e}"}

    latest = str(manifest.get("version", "")).strip()
    dl_url = str(manifest.get("download_url") or manifest.get("exe_url") or "").strip()
    if not latest:
        return {"ok": False, "update_available": False, "error": "Manifest missing 'version' field."}

    is_newer = parse_version(latest) > parse_version(CURRENT_VERSION)
    pkg_type = str(manifest.get("package_type", "")).strip().lower()
    if not pkg_type:
        pkg_type = "zip" if dl_url.lower().endswith(".zip") else "exe"

    return {
        "ok": True,
        "update_available": is_newer and bool(dl_url),
        "current_version": CURRENT_VERSION,
        "latest_version": latest,
        "download_url": dl_url,
        "notes": str(manifest.get("notes", "")).strip(),
        "sha256": str(manifest.get("sha256", "")).strip().lower(),
        "package_type": pkg_type,
    }


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest().lower()


def download_and_apply_update(
    update_info: Dict[str, Any],
    progress_cb: Optional[Callable[[str], None]] = None,
) -> Tuple[bool, str]:
    """
    Download the update package, verify checksum if present, and apply in-place
    without running the full installer.
    """
    dl_url = str(update_info.get("download_url", "")).strip()
    pkg_type = str(update_info.get("package_type", "exe")).lower()
    expected_sha = str(update_info.get("sha256", "")).strip().lower()

    if not dl_url:
        return False, "Missing download URL in update manifest."

    stage_dir = tempfile.mkdtemp(prefix="wintask_upd_")
    filename = "update.zip" if pkg_type == "zip" else "WinTaskInspector_new.exe"
    staged_file = os.path.join(stage_dir, filename)

    try:
        if progress_cb:
            progress_cb("Downloading update...")
        if os.path.isfile(dl_url):
            shutil.copy2(dl_url, staged_file)
        else:
            req = urllib.request.Request(
                dl_url,
                headers={"User-Agent": f"WinTaskInspector/{CURRENT_VERSION}"},
            )
            with urllib.request.urlopen(req, timeout=30) as resp, open(staged_file, "wb") as out:
                while True:
                    chunk = resp.read(65536)
                    if not chunk:
                        break
                    out.write(chunk)

        if expected_sha:
            if progress_cb:
                progress_cb("Verifying SHA-256 checksum...")
            actual = _sha256_file(staged_file)
            if actual != expected_sha:
                return False, f"Checksum mismatch! Expected {expected_sha}, got {actual}."

        app_dir = _app_dir()
        if pkg_type == "zip" and not getattr(sys, "frozen", False):
            if progress_cb:
                progress_cb("Applying patch files...")
            with zipfile.ZipFile(staged_file, "r") as zf:
                zf.extractall(app_dir)
            subprocess.Popen([sys.executable, os.path.join(app_dir, "desktop_app.py")], cwd=app_dir)
            return True, "Patch applied. Restarting WinTask Inspector..."

        # Frozen binary replacement: swap executable after current process exits
        default_bin = "WinTaskInspector.exe" if sys.platform == "win32" else "WinTaskInspector"
        target_exe = sys.executable if getattr(sys, "frozen", False) else os.path.join(app_dir, default_bin)
        if pkg_type == "zip":
            with zipfile.ZipFile(staged_file, "r") as zf:
                zf.extractall(stage_dir)
            extracted_exe = os.path.join(stage_dir, default_bin)
            if not os.path.isfile(extracted_exe):
                return False, f"Update zip does not contain {default_bin}."
            staged_file = extracted_exe

        if progress_cb:
            progress_cb("Applying update and restarting...")

        pid = os.getpid()
        ppid = os.getppid() if getattr(sys, "frozen", False) else 0
        if sys.platform == "win32":
            bat_path = os.path.join(stage_dir, "apply_update.bat")
            wait_ppid = (
                f":waitppid\r\n"
                f"tasklist /FI \"PID eq {ppid}\" 2>nul | find \"{ppid}\" >nul\r\n"
                f"if not errorlevel 1 (\r\n"
                f"  timeout /t 1 /nobreak >nul\r\n"
                f"  goto waitppid\r\n"
                f")\r\n"
                if ppid
                else ""
            )
            bat_script = (
                "@echo off\r\n"
                "set \"_MEIPASS=\"\r\n"
                "set \"_MEIPASS2=\"\r\n"
                "set \"PYINSTALLER_RESET_ENVIRONMENT=1\"\r\n"
                f":waitloop\r\n"
                f"tasklist /FI \"PID eq {pid}\" 2>nul | find \"{pid}\" >nul\r\n"
                f"if not errorlevel 1 (\r\n"
                f"  timeout /t 1 /nobreak >nul\r\n"
                f"  goto waitloop\r\n"
                f")\r\n"
                f"{wait_ppid}"
                "set /a tries=0\r\n"
                ":copyloop\r\n"
                f"copy /Y \"{staged_file}\" \"{target_exe}\" >nul 2>&1\r\n"
                "if errorlevel 1 (\r\n"
                "  set /a tries+=1\r\n"
                "  if %tries% lss 15 (\r\n"
                "    timeout /t 1 /nobreak >nul\r\n"
                "    goto copyloop\r\n"
                "  )\r\n"
                ")\r\n"
                f"start \"\" \"{target_exe}\"\r\n"
                f"rmdir /S /Q \"{stage_dir}\" >nul 2>&1\r\n"
            )
            with open(bat_path, "w", encoding="ascii") as bf:
                bf.write(bat_script)
            clean_env = {k: v for k, v in os.environ.items() if k not in ("_MEIPASS", "_MEIPASS2")}
            clean_env["PYINSTALLER_RESET_ENVIRONMENT"] = "1"
            subprocess.Popen(
                ["cmd.exe", "/c", bat_path],
                env=clean_env,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        else:
            sh_path = os.path.join(stage_dir, "apply_update.sh")
            sh_script = (
                "#!/usr/bin/env sh\n"
                f"while kill -0 {pid} 2>/dev/null; do sleep 0.5; done\n"
                f"cp -f '{staged_file}' '{target_exe}'\n"
                f"chmod +x '{target_exe}'\n"
                f"nohup '{target_exe}' >/dev/null 2>&1 &\n"
                f"rm -rf '{stage_dir}'\n"
            )
            with open(sh_path, "w", encoding="utf-8") as sf:
                sf.write(sh_script)
            os.chmod(sh_path, 0o755)
            subprocess.Popen(["sh", sh_path])

        return True, "Update downloaded! Restarting WinTask Inspector..."
    except Exception as e:
        return False, f"Update failed: {e}"
