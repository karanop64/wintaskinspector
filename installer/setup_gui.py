"""
Native Windows GUI Setup Wizard for WinTask Inspector.
Compiled into WinTaskInspector-Setup.exe with embedded WinTaskInspector.exe.
"""

import ctypes
import os
import shutil
import subprocess
import sys
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
import winreg

APP_NAME = "WinTask Inspector"
APP_VERSION = "1.0.0"
PUBLISHER = "WinTask Inspector"
UNINSTALL_KEY = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\WinTaskInspector"


def resource_dir() -> str:
    if getattr(sys, "frozen", False):
        return getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(sys.executable)))
    return os.path.dirname(os.path.abspath(__file__))


def create_shortcut(target: str, shortcut_path: str, work_dir: str, description: str) -> None:
    """Create a Windows .lnk shortcut via PowerShell WScript.Shell."""
    ps = (
        f"$ws = New-Object -ComObject WScript.Shell; "
        f"$sc = $ws.CreateShortcut('{shortcut_path.replace(chr(39), chr(39)*2)}'); "
        f"$sc.TargetPath = '{target.replace(chr(39), chr(39)*2)}'; "
        f"$sc.WorkingDirectory = '{work_dir.replace(chr(39), chr(39)*2)}'; "
        f"$sc.Description = '{description.replace(chr(39), chr(39)*2)}'; "
        f"$sc.Save()"
    )
    subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps],
        check=True,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )


def register_uninstaller(install_dir: str, exe_path: str, uninstall_bat: str) -> None:
    """Register app in Windows Add or Remove Programs (HKCU)."""
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, UNINSTALL_KEY) as key:
        winreg.SetValueEx(key, "DisplayName", 0, winreg.REG_SZ, APP_NAME)
        winreg.SetValueEx(key, "DisplayVersion", 0, winreg.REG_SZ, APP_VERSION)
        winreg.SetValueEx(key, "Publisher", 0, winreg.REG_SZ, PUBLISHER)
        winreg.SetValueEx(key, "InstallLocation", 0, winreg.REG_SZ, install_dir)
        winreg.SetValueEx(key, "DisplayIcon", 0, winreg.REG_SZ, exe_path)
        winreg.SetValueEx(key, "UninstallString", 0, winreg.REG_SZ, f'"{uninstall_bat}"')
        winreg.SetValueEx(key, "NoModify", 0, winreg.REG_DWORD, 1)
        winreg.SetValueEx(key, "NoRepair", 0, winreg.REG_DWORD, 1)


class SetupWizard(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title(f"{APP_NAME} Setup v{APP_VERSION}")
        self.geometry("500x340")
        self.resizable(False, False)

        default_dir = os.path.join(
            os.environ.get("LOCALAPPDATA", os.path.expanduser("~")),
            "WinTaskInspector",
        )
        self.install_dir_var = tk.StringVar(value=default_dir)
        self.desktop_var = tk.BooleanVar(value=True)
        self.start_menu_var = tk.BooleanVar(value=True)
        self.launch_var = tk.BooleanVar(value=True)
        self.status_var = tk.StringVar(value="Ready to install.")

        self._build_ui()

    def _build_ui(self) -> None:
        header = tk.Frame(self, bg="#1f6feb", height=64)
        header.pack(fill="x")
        header.pack_propagate(False)
        tk.Label(
            header,
            text=f"{APP_NAME} Setup",
            font=("Segoe UI", 15, "bold"),
            fg="white",
            bg="#1f6feb",
        ).pack(anchor="w", padx=18, pady=(10, 0))
        tk.Label(
            header,
            text=f"Version {APP_VERSION} — Windows Process & Threat Inspector",
            font=("Segoe UI", 9),
            fg="#dbeafe",
            bg="#1f6feb",
        ).pack(anchor="w", padx=18)

        body = tk.Frame(self, padx=20, pady=14)
        body.pack(fill="both", expand=True)

        tk.Label(body, text="Install Folder:", font=("Segoe UI", 9, "bold")).pack(anchor="w")
        dir_row = tk.Frame(body)
        dir_row.pack(fill="x", pady=(4, 12))
        tk.Entry(dir_row, textvariable=self.install_dir_var, font=("Segoe UI", 9)).pack(
            side="left", fill="x", expand=True, padx=(0, 8)
        )
        tk.Button(dir_row, text="Browse...", command=self._browse).pack(side="right")

        tk.Checkbutton(
            body, text="Create Desktop shortcut", variable=self.desktop_var
        ).pack(anchor="w", pady=2)
        tk.Checkbutton(
            body, text="Create Start Menu shortcut", variable=self.start_menu_var
        ).pack(anchor="w", pady=2)
        tk.Checkbutton(
            body, text="Launch WinTask Inspector after installation", variable=self.launch_var
        ).pack(anchor="w", pady=2)

        self.progress = ttk.Progressbar(body, mode="determinate", maximum=100)
        self.progress.pack(fill="x", pady=(14, 4))
        tk.Label(body, textvariable=self.status_var, font=("Segoe UI", 9), fg="#555").pack(anchor="w")

        btn_row = tk.Frame(self, padx=20, pady=12)
        btn_row.pack(fill="x", side="bottom")
        self.cancel_btn = tk.Button(btn_row, text="Cancel", width=10, command=self.destroy)
        self.cancel_btn.pack(side="right")
        self.install_btn = tk.Button(
            btn_row,
            text="Install",
            width=12,
            bg="#1f6feb",
            fg="white",
            font=("Segoe UI", 9, "bold"),
            command=self._start_install,
        )
        self.install_btn.pack(side="right", padx=(0, 8))

    def _browse(self) -> None:
        chosen = filedialog.askdirectory(initialdir=self.install_dir_var.get())
        if chosen:
            self.install_dir_var.set(chosen)

    def _start_install(self) -> None:
        self.install_btn.config(state="disabled")
        self.cancel_btn.config(state="disabled")
        threading.Thread(target=self._run_install, daemon=True).start()

    def _run_install(self) -> None:
        try:
            install_dir = self.install_dir_var.get().strip()
            src = resource_dir()
            os.makedirs(install_dir, exist_ok=True)

            self._set_progress(20, "Copying WinTaskInspector.exe...")
            exe_src = os.path.join(src, "WinTaskInspector.exe")
            exe_dst = os.path.join(install_dir, "WinTaskInspector.exe")
            shutil.copy2(exe_src, exe_dst)

            self._set_progress(45, "Copying uninstaller...")
            for fn in ("uninstall.ps1", "uninstall.bat"):
                s = os.path.join(src, fn)
                if os.path.isfile(s):
                    shutil.copy2(s, os.path.join(install_dir, fn))

            if self.desktop_var.get():
                self._set_progress(65, "Creating Desktop shortcut...")
                desktop = os.path.join(os.path.expanduser("~"), "Desktop")
                onedrive_desktop = os.path.join(os.path.expanduser("~"), "OneDrive", "Desktop")
                target_desktop = onedrive_desktop if os.path.isdir(onedrive_desktop) else desktop
                create_shortcut(
                    exe_dst,
                    os.path.join(target_desktop, f"{APP_NAME}.lnk"),
                    install_dir,
                    "Windows Task Manager & Suspicious Running File Inspector",
                )

            if self.start_menu_var.get():
                self._set_progress(80, "Creating Start Menu shortcut...")
                start_menu = os.path.join(
                    os.environ.get("APPDATA", ""),
                    "Microsoft",
                    "Windows",
                    "Start Menu",
                    "Programs",
                )
                os.makedirs(start_menu, exist_ok=True)
                create_shortcut(
                    exe_dst,
                    os.path.join(start_menu, f"{APP_NAME}.lnk"),
                    install_dir,
                    "Windows Task Manager & Suspicious Running File Inspector",
                )

            self._set_progress(92, "Registering in Windows Apps & Features...")
            register_uninstaller(
                install_dir,
                exe_dst,
                os.path.join(install_dir, "uninstall.bat"),
            )

            self._set_progress(100, "Installation complete!")
            launch = self.launch_var.get()
            self.after(0, lambda: self._finish(exe_dst, install_dir, launch))
        except Exception as exc:
            self.after(0, lambda: self._fail(str(exc)))

    def _set_progress(self, val: int, text: str) -> None:
        self.after(0, lambda: (self.progress.configure(value=val), self.status_var.set(text)))

    def _finish(self, exe_dst: str, install_dir: str, launch: bool) -> None:
        messagebox.showinfo(
            f"{APP_NAME} Setup",
            f"{APP_NAME} v{APP_VERSION} was installed to:\n{install_dir}",
        )
        if launch:
            subprocess.Popen([exe_dst], cwd=install_dir)
        self.destroy()

    def _fail(self, err: str) -> None:
        messagebox.showerror(f"{APP_NAME} Setup Error", f"Installation failed:\n{err}")
        self.install_btn.config(state="normal")
        self.cancel_btn.config(state="normal")


if __name__ == "__main__":
    app = SetupWizard()
    app.mainloop()
