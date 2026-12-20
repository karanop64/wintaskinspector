"""
Local Web Server & API for WinTask Inspector.
Serves the Task Manager UI and exposes endpoints to list processes,
inspect file hashes/signatures, stop/delete running programs, and search on the web.
"""

import argparse
import ctypes
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import mimetypes
import os
import subprocess
import sys
import threading
import urllib.parse
import webbrowser

import process_inspector as pi
import threat_detector as td

if getattr(sys, "frozen", False):
    BASE_DIR = os.path.dirname(os.path.abspath(sys.executable))
    RESOURCE_DIR = getattr(sys, "_MEIPASS", BASE_DIR)
else:
    BASE_DIR = os.path.dirname(os.path.abspath(__file__))
    RESOURCE_DIR = BASE_DIR
STATIC_DIR = os.path.join(RESOURCE_DIR, "static")


def build_search_url(engine: str, name: str, sha256: str = "") -> str:
    """Build a web search URL for a specific process, file hash, or IP address."""
    engine = (engine or "google").lower()
    if engine == "virustotal_ip":
        clean_ip = urllib.parse.quote_plus(name)
        return f"https://www.virustotal.com/gui/ip-address/{clean_ip}"
    if engine == "virustotal":
        if sha256:
            return f"https://www.virustotal.com/gui/file/{sha256}"
        q = urllib.parse.quote_plus(name)
        return f"https://www.virustotal.com/gui/search/{q}"
    if engine == "bing":
        q = urllib.parse.quote_plus(f'"{name}" windows process safe OR malware')
        return f"https://www.bing.com/search?q={q}"
    # Default: Google
    q = urllib.parse.quote_plus(f'"{name}" process windows safe OR malware')
    return f"https://www.google.com/search?q={q}"


class AppHandler(BaseHTTPRequestHandler):
    """HTTP request handler for static UI and JSON API."""

    def log_message(self, format: str, *args) -> None:
        # Keep console output clean
        pass

    def _send_json(self, status_code: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self) -> dict:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0:
            return {}
        raw = self.rfile.read(length)
        return json.loads(raw.decode("utf-8"))

    def _serve_static(self, rel_path: str) -> None:
        if rel_path in ("", "/"):
            rel_path = "/index.html"
        safe_rel = os.path.normpath(rel_path.lstrip("/"))
        if safe_rel.startswith(".."):
            self.send_error(403, "Forbidden")
            return
        full_path = os.path.join(STATIC_DIR, safe_rel)
        if not os.path.isfile(full_path):
            self.send_error(404, "Not Found")
            return

        mime_type, _ = mimetypes.guess_type(full_path)
        if not mime_type:
            mime_type = "application/octet-stream"
        with open(full_path, "rb") as f:
            data = f.read()

        self.send_response(200)
        self.send_header("Content-Type", f"{mime_type}; charset=utf-8" if mime_type.startswith("text/") or mime_type == "application/javascript" else mime_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path == "/api/processes":
            qs = urllib.parse.parse_qs(parsed.query)
            deep_scan = qs.get("deep", ["0"])[0] in ("1", "true", "yes")
            try:
                procs = pi.list_processes(deep_scan=deep_scan)
                counts = {
                    "total": len(procs),
                    "windows": sum(1 for p in procs if p["category"] == "windows"),
                    "third_party": sum(1 for p in procs if p["category"] == "third_party"),
                    "suspicious": sum(1 for p in procs if p["category"] == "suspicious"),
                }
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "is_admin": pi.is_admin(),
                        "deep_scan": deep_scan,
                        "counts": counts,
                        "processes": procs,
                    },
                )
            except Exception as e:
                self._send_json(500, {"ok": False, "error": str(e)})
            return

        if path == "/api/process/details":
            qs = urllib.parse.parse_qs(parsed.query)
            pid = int(qs.get("pid", ["0"])[0])
            proc_path = qs.get("path", [""])[0]
            try:
                details = pi.get_process_details(pid=pid, path=proc_path)
                self._send_json(200, {"ok": True, "details": details})
            except Exception as e:
                self._send_json(500, {"ok": False, "error": str(e)})
            return

        self._serve_static(path)

    def do_POST(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        try:
            body = self._read_json_body()
        except Exception as e:
            self._send_json(400, {"ok": False, "error": f"Invalid JSON: {e}"})
            return

        if path == "/api/process/stop":
            pid = int(body.get("pid", 0))
            force = bool(body.get("force", False))
            ok, msg = pi.stop_process(pid=pid, force=force)
            self._send_json(200 if ok else 400, {"ok": ok, "message": msg})
            return

        if path == "/api/process/delete":
            pid = int(body.get("pid", 0))
            proc_path = str(body.get("path", ""))
            permanent = bool(body.get("permanent", False))
            ok, msg = pi.delete_running_program(pid=pid, path=proc_path, permanent=permanent)
            self._send_json(200 if ok else 400, {"ok": ok, "message": msg})
            return

        if path == "/api/process/threat-intel":
            sha256 = str(body.get("sha256", "")).strip()
            proc_path = str(body.get("path", "")).strip()
            if not sha256 and proc_path:
                sha256 = pi.get_file_sha256(proc_path)
            if not sha256:
                self._send_json(400, {"ok": False, "error": "No SHA-256 hash or readable file path provided."})
                return
            intel = td.check_free_threat_intel(sha256)
            self._send_json(200, intel)
            return

        if path == "/api/search-web":
            engine = str(body.get("engine", "google"))
            items = body.get("items", [])
            open_in_browser = bool(body.get("open_in_browser", True))
            urls = []
            seen = set()
            for item in items:
                name = str(item.get("name", "")).strip()
                proc_path = str(item.get("path", "")).strip()
                if not name:
                    continue
                key = (name.lower(), proc_path.lower())
                if key in seen:
                    continue
                seen.add(key)

                sha256 = str(item.get("sha256", "")).strip()
                if engine.lower() == "virustotal" and not sha256 and proc_path:
                    sha256 = pi.get_file_sha256(proc_path)

                url = build_search_url(engine=engine, name=name, sha256=sha256)
                urls.append({"name": name, "url": url, "sha256": sha256})

            if open_in_browser:
                for entry in urls[:10]:  # Cap at 10 tabs to avoid flooding browser
                    webbrowser.open_new_tab(entry["url"])

            self._send_json(200, {"ok": True, "urls": urls, "opened": min(len(urls), 10)})
            return

        if path == "/api/relaunch-admin":
            if pi.is_admin():
                self._send_json(200, {"ok": True, "message": "Already running as Administrator."})
                return
            try:
                if getattr(sys, "frozen", False):
                    ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, "", BASE_DIR, 1)
                else:
                    script = os.path.abspath(__file__)
                    params = f'"{script}"'
                    ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, params, BASE_DIR, 1)
                self._send_json(200, {"ok": True, "message": "Requested Administrator launch."})
                threading.Timer(0.5, lambda: os._exit(0)).start()
            except Exception as e:
                self._send_json(500, {"ok": False, "error": str(e)})
            return

        self._send_json(404, {"ok": False, "error": "Unknown API endpoint"})


def _find_app_browser() -> str:
    """Locate Microsoft Edge or Google Chrome for standalone --app desktop window mode."""
    candidates = [
        os.path.join(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"), "Microsoft", "Edge", "Application", "msedge.exe"),
        os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "Microsoft", "Edge", "Application", "msedge.exe"),
        os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "Google", "Chrome", "Application", "chrome.exe"),
        os.path.join(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"), "Google", "Chrome", "Application", "chrome.exe"),
        os.path.join(os.environ.get("LOCALAPPDATA", ""), "Google", "Chrome", "Application", "chrome.exe"),
    ]
    for path in candidates:
        if path and os.path.isfile(path):
            return path
    return ""


def _launch_desktop_window(url: str, server: ThreadingHTTPServer) -> None:
    """Open the UI in a standalone desktop app window (no address bar/tabs) and exit when closed."""
    browser = _find_app_browser()
    if browser:
        profile_dir = os.path.join(
            os.environ.get("LOCALAPPDATA", os.path.expanduser("~")),
            "WinTaskInspector",
            "AppProfile",
        )
        os.makedirs(profile_dir, exist_ok=True)
        try:
            proc = subprocess.Popen(
                [
                    browser,
                    f"--app={url}",
                    f"--user-data-dir={profile_dir}",
                    "--window-size=1360,840",
                    "--no-first-run",
                    "--no-default-browser-check",
                ]
            )
            proc.wait()
            server.shutdown()
            return
        except Exception:
            pass
    webbrowser.open(url)


def main() -> None:
    parser = argparse.ArgumentParser(description="WinTask Inspector Desktop App")
    parser.add_argument("--port", type=int, default=8765, help="Port to listen on (default: 8765)")
    parser.add_argument("--no-browser", action="store_true", help="Do not auto-open desktop window")
    args = parser.parse_args()

    port = args.port
    server = None
    for candidate in (port, 0):
        try:
            server = ThreadingHTTPServer(("127.0.0.1", candidate), AppHandler)
            port = server.server_address[1]
            break
        except OSError:
            continue

    if server is None:
        raise RuntimeError("Could not bind local HTTP server.")

    url = f"http://127.0.0.1:{port}/"
    print(f"WinTask Inspector running at {url}")
    if not args.no_browser:
        threading.Thread(target=_launch_desktop_window, args=(url, server), daemon=True).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down...")
        server.shutdown()


if __name__ == "__main__":
    main()
