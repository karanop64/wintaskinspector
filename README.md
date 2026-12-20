# WinTask Inspector

A lightweight Windows Task Manager & Running File Inspector built with pure Python (no external packages required).

## Features
- **Live Process & Running File Scanner**: Reads all running Windows processes, PIDs, memory usage, threads, publisher metadata, and executable paths via Win32 APIs.
- **Automatic Separation**:
  - **Windows Provided (`windows`)**: Core Windows OS & Microsoft system executables located in `C:\Windows` or `WindowsApps`.
  - **Third-Party (`third_party`)**: Standard user-installed and third-party programs.
  - **Suspicious (`suspicious`)**: Flags potential masquerading (e.g., `svchost.exe` running outside `C:\Windows`), executables running from `Temp`, `Downloads`, or `Users\Public`, double extensions (`.pdf.exe`), or missing publisher metadata.
- **Stop & Delete Running Programs**:
  - **Stop Process**: Terminates a running process with confirmation and critical OS process warnings.
  - **Stop & Delete File**: Stops the process to release Windows file locks, then moves the executable to the Recycle Bin (or permanently deletes if selected). Protected Windows OS files cannot be deleted.
- **Web Search (Single or All Suspicious)**:
  - Search Google or check SHA-256 hashes on VirusTotal for any selected process.
  - One-click **Search All Suspicious (Google)** and **VirusTotal All Suspicious** buttons in the top bar.

## How to Run
Double-click `run.bat` or run:
```powershell
python app.py
```
The app will start locally on `http://127.0.0.1:8765` and open in your browser.
