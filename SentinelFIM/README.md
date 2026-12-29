# SentinelFIM
Endpoint File Integrity Monitoring and Threat Detection System.

## Problem
Unauthorised or accidental file changes often go unnoticed. SentinelFIM records them for investigation. It **detects and monitors; it does not prevent attacks**.

## Features
SHA-256 baseline; real-time create/modify/delete/rename detection; detection of changes made while stopped; multiple folders; exclusions; state-based duplicate suppression; chunked hashing; HMAC seal on the baseline; dashboard, alerts, history, CSV export; rotating log.

Severity: INFO (new ordinary file, restored file), WARNING (change to an ordinary file), CRITICAL (modified/deleted/renamed script or executable, baseline tampering). Severity is a triage hint, not proof of attack.

## Technologies and architecture
Python, Tkinter, hashlib, Watchdog, SQLite, CSV.
`monitoring/` queues file events → `core/engine.py` compares disk with SQLite and logs → `gui/` polls the database. `reports/` exports CSV. Data lives in `~/.sentinelfim` (`fim.db`, `seal.key`, `logs/`).

## Install and run (Windows)
Install Python 3.13 from python.org (keep "tcl/tk" selected). In PowerShell, inside the project folder:

    py -3.13 -m venv .venv
    .\.venv\Scripts\python -m pip install -r requirements.txt
    .\.venv\Scripts\python main.py

Linux/macOS: `python3 -m venv .venv && .venv/bin/pip install -r requirements.txt && .venv/bin/python main.py`

## Testing
Automated: `.\.venv\Scripts\python -m unittest tests.test_fim -v`

Manual: make an empty `C:\fim-sample` with a few text files, add it under Monitored Directories, press Start monitoring, then:
1. Create a file → CREATED
2. Edit a file → MODIFIED, with both hashes
3. Delete a file → DELETED
4. Rename a file → RENAMED
5. Edit several files → one MODIFIED each
6. Stop, edit a file, Start → MODIFIED

Results (27 Dec 2026, Linux, Python 3.12.3): 6/6 automated tests passed (create, multiple modify, delete, rename, stop/edit/restart, tamper plus CSV export). **Not tested:** the GUI, Windows, Python 3.13.

## Screenshots
None yet. Capture the Dashboard and Security Alerts pages after the manual test.

## Limitations
- An attacker with your account's access can read the seal key, rewrite the database or stop the app.
- Does not identify which user or process made a change.
- A file both renamed and edited between checks appears as delete plus create. Identical files may be paired wrongly.
- Empty folders and permission-only changes are not reported; symlinks are skipped.
- Very large trees make scans slow; the file table shows 2,000 rows.
- Network drives may not deliver events; use Verify integrity now.

## Future improvements
OS-protected key storage, email/SIEM alerts, scheduled scans, process attribution, packaged installer.
