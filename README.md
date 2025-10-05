# Keylogger Detection Tool (Web) - Enhanced

A student-friendly, educational Keylogger Detection Tool with a web frontend (Flask) and enhanced detection capabilities.

## Features added
1. **YARA-like signatures & hash-based detection**: Simple signature rules and known-bad file hashes (SHA-256).
2. **Pretty HTML/CSS Frontend**: Flask app serving a responsive UI (no external dependencies).
3. **Scheduled Scans & Scan History**: APScheduler runs periodic scans; results stored in `logs/scans.json` and `logs/scans.log`.
4. Export reports as JSON from the web UI.
5. PyInstaller guidance for creating a standalone executable.

## Requirements
- Python 3.8+
- Install dependencies:
```
pip install -r requirements.txt
```

## Run (development)
```
python app.py
# open http://127.0.0.1:5000 in your browser
```

## Build a standalone executable (optional)
Install PyInstaller:
```
pip install pyinstaller
```
Then run:
```
pyinstaller --onefile --add-data "templates:templates" --add-data "static:static" app.py
```
On Windows, adjust the `--add-data` separator to `;` instead of `:`.

## Important notes
- This is educational only. Do not use it as a replacement for professional AV.
- Do not run or distribute real malware.
