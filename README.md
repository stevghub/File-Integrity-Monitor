# fim-lite

Simple file integrity monitor. Tracks file changes with hashes. Watches folders in real time. Sends alerts.

## Features

* Baseline and rescan
* Real time watch with debounce
* SHA256 per file
* Ignore patterns
* JSON log
* Optional Slack or email alerts

## Requirements

* Python 3.10 or later
* Linux or Windows
* For real time watch, watchdog package

## Quick start

```bash
git clone https://github.com/youruser/fim-lite.git
cd fim-lite/fim
python -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt

cp ../config.yaml.example ./config.yaml
python fim.py baseline
python fim.py scan
python fim.py watch
```

Windows

```powershell
cd fim-lite\fim
python -m venv .venv
. .venv\Scripts\activate
pip install -r requirements.txt
copy ..\config.yaml.example config.yaml
python fim.py baseline
python fim.py watch
```

## Repo layout

```
fim-lite
├─ README.md
├─ fim
│  ├─ fim.py
│  ├─ hasher.py
│  ├─ watcher.py
│  ├─ db.py
│  ├─ ignore_patterns.txt
│  ├─ requirements.txt
│  └─ config.yaml.example
├─ alerts
│  ├─ slack_alert.py
│  └─ email_alert.py
├─ scripts
│  ├─ install_systemd.sh
│  ├─ fim.service
│  └─ windows_task.ps1
└─ tests
   └─ test_hasher.py
```

## Config

`fim/config.yaml.example`

```yaml
paths:
  - /etc
  - /var/www
ignore:
  - "*.log"
  - "/var/www/cache/*"
db_path: "./fimdb.json"
log_path: "./events.jsonl"
debounce_ms: 500
alert:
  slack_webhook: ""
  email:
    smtp_host: "smtp.example.com"
    smtp_port: 587
    username: "user@example.com"
    password: ""
    to: ["soc@example.com"]
```

## Install as a service on Linux

```bash
cd scripts
sudo ./install_systemd.sh
```

`scripts/install_systemd.sh`

```bash
#!/usr/bin/env bash
set -e
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
python3 -m venv "$ROOT/.venv"
"$ROOT/.venv/bin/pip" install -r "$ROOT/fim/requirements.txt"
sudo cp "$ROOT/scripts/fim.service" /etc/systemd/system/fim.service
sudo systemctl daemon-reload
sudo systemctl enable fim
sudo systemctl start fim
```

`scripts/fim.service`

```ini
[Unit]
Description=FIM Lite
After=network.target

[Service]
Type=simple
WorkingDirectory=/opt/fim-lite/fim
ExecStart=/opt/fim-lite/.venv/bin/python fim.py watch
Restart=always
User=root

[Install]
WantedBy=multi-user.target
```

## Windows scheduled task

`scripts/windows_task.ps1`

```powershell
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$Venv = Join-Path $Root "..\fim\.venv\Scripts\python.exe"
$Script = Join-Path $Root "..\fim\fim.py"

schtasks /Create /TN "FIM Watch" /TR "`"$Venv`" `"$Script`" watch" /SC ONSTART /RL HIGHEST /F
```

## Python packages

`fim/requirements.txt`

```
watchdog==5.0.3
pyyaml==6.0.2
requests==2.32.3
```

## Core code

`fim/hasher.py`

```python
from pathlib import Path
import hashlib

BUF = 1024 * 1024

def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            b = f.read(BUF)
            if not b:
                break
            h.update(b)
    return h.hexdigest()
```

`fim/db.py`

```python
import json
from pathlib import Path
from typing import Dict

def load_db(path: Path) -> Dict[str, str]:
    if not path.exists():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))

def save_db(path: Path, data: Dict[str, str]) -> None:
    path.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")
```

`fim/watcher.py`

```python
import time
from pathlib import Path
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

class DebouncedHandler(FileSystemEventHandler):
    def __init__(self, callback, debounce_ms: int = 500):
        self.callback = callback
        self.debounce_ms = debounce_ms
        self.last = {}

    def on_any_event(self, event):
        if event.is_directory:
            return
        p = Path(event.src_path)
        now = time.time() * 1000
        if p in self.last and now - self.last[p] < self.debounce_ms:
            return
        self.last[p] = now
        self.callback(p)

def watch(paths, handler):
    obs = Observer()
    for p in paths:
        obs.schedule(handler, str(p), recursive=True)
    obs.start()
    try:
        while True:
            time.sleep(1)
    finally:
        obs.stop()
        obs.join()
```

`fim/fim.py`

```python
import argparse, json, time
from pathlib import Path
import yaml
from hasher import sha256_file
from db import load_db, save_db
from watcher import DebouncedHandler, watch

def load_config():
    cfg_path = Path("config.yaml")
    cfg = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
    paths = [Path(p).resolve() for p in cfg.get("paths", [])]
    ignore = cfg.get("ignore", [])
    db_path = Path(cfg.get("db_path", "./fimdb.json"))
    log_path = Path(cfg.get("log_path", "./events.jsonl"))
    debounce = int(cfg.get("debounce_ms", 500))
    alert = cfg.get("alert", {})
    return paths, ignore, db_path, log_path, debounce, alert

def should_ignore(path: Path, patterns) -> bool:
    from fnmatch import fnmatch
    s = str(path)
    for pat in patterns:
        if fnmatch(s, pat):
            return True
    return False

def list_files(paths, patterns):
    for root in paths:
        for p in root.rglob("*"):
            if p.is_file() and not should_ignore(p, patterns):
                yield p

def event_log(log_path: Path, evt: dict):
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with log_path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(evt) + "\n")

def do_baseline():
    paths, ignore, db_path, log_path, _, _ = load_config()
    db = {}
    for p in list_files(paths, ignore):
        try:
            db[str(p)] = sha256_file(p)
        except Exception as e:
            event_log(log_path, {"ts": time.time(), "type": "error", "path": str(p), "err": str(e)})
    save_db(db_path, db)
    print(f"Baseline saved to {db_path}")

def compare_and_log(current, db, log_path, alert):
    added = [p for p in current.keys() if p not in db]
    removed = [p for p in db.keys() if p not in current]
    changed = [p for p, h in current.items() if p in db and db[p] != h]

    for p in added:
        event_log(log_path, {"ts": time.time(), "type": "added", "path": p})
    for p in removed:
        event_log(log_path, {"ts": time.time(), "type": "removed", "path": p})
    for p in changed:
        event_log(log_path, {"ts": time.time(), "type": "changed", "path": p})

    if added or removed or changed:
        try_send_alert(alert, added, removed, changed)

def try_send_alert(alert, added, removed, changed):
    try:
        from pathlib import Path
        if alert.get("slack_webhook"):
            from alerts.slack_alert import send_slack
            send_slack(alert["slack_webhook"], added, removed, changed)
        if alert.get("email", {}).get("smtp_host"):
            from alerts.email_alert import send_email
            send_email(alert["email"], added, removed, changed)
    except Exception:
        pass

def do_scan():
    paths, ignore, db_path, log_path, _, alert = load_config()
    db = load_db(db_path)
    current = {}
    for p in list_files(paths, ignore):
        try:
            current[str(p)] = sha256_file(p)
        except Exception as e:
            event_log(log_path, {"ts": time.time(), "type": "error", "path": str(p), "err": str(e)})
    compare_and_log(current, db, log_path, alert)
    save_db(db_path, current)
    print("Scan complete")

def do_watch():
    paths, ignore, db_path, log_path, debounce, alert = load_config()
    db = load_db(db_path)

    def on_change(p: Path):
        if should_ignore(p, ignore) or not p.exists() or not p.is_file():
            return
        new = sha256_file(p)
        key = str(p)
        if key not in db:
            event_log(log_path, {"ts": time.time(), "type": "added", "path": key})
            try_send_alert(alert, [key], [], [])
        elif db[key] != new:
            event_log(log_path, {"ts": time.time(), "type": "changed", "path": key})
            try_send_alert(alert, [], [], [key])
        db[key] = new
        save_db(db_path, db)

    handler = DebouncedHandler(lambda p: on_change(p), debounce)
    print("Watching")
    from watchdog.observers import Observer  # ensure import present
    watch(paths, handler)

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["baseline", "scan", "watch"])
    args = ap.parse_args()
    if args.cmd == "baseline":
        do_baseline()
    elif args.cmd == "scan":
        do_scan()
    elif args.cmd == "watch":
        do_watch()
```

## Alerts

`alerts/slack_alert.py`

```python
import requests

def send_slack(webhook, added, removed, changed):
    text = []
    if added:
        text.append(f"Added {len(added)} files")
    if removed:
        text.append(f"Removed {len(removed)} files")
    if changed:
        text.append(f"Changed {len(changed)} files")
    msg = {"text": "FIM alert. " + ". ".join(text)}
    requests.post(webhook, json=msg, timeout=5)
```

`alerts/email_alert.py`

```python
import smtplib, ssl
from email.message import EmailMessage

def send_email(cfg, added, removed, changed):
    msg = EmailMessage()
    msg["Subject"] = "FIM alert"
    msg["From"] = cfg["username"]
    msg["To"] = ", ".join(cfg["to"])
    body = []
    if added:
        body.append("Added\n" + "\n".join(added[:20]))
    if removed:
        body.append("Removed\n" + "\n".join(removed[:20]))
    if changed:
        body.append("Changed\n" + "\n".join(changed[:20]))
    msg.set_content("\n\n".join(body) or "Events recorded")

    ctx = ssl.create_default_context()
    with smtplib.SMTP(cfg["smtp_host"], cfg["smtp_port"]) as s:
        s.starttls(context=ctx)
        if cfg.get("password"):
            s.login(cfg["username"], cfg["password"])
        s.send_message(msg)
```

## Tests

`tests/test_hasher.py`

```python
from pathlib import Path
from fim.hasher import sha256_file

def test_sha256_file(tmp_path: Path):
    f = tmp_path / "a.txt"
    f.write_text("abc", encoding="utf-8")
    h = sha256_file(f)
    assert h == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
```

## Ignore patterns

`fim/ignore_patterns.txt`

```
*.tmp
*.log
*.swp
node_modules/*
__pycache__/*
```

## Logs and DB

* `events.jsonl` holds a line per event
* `fimdb.json` holds the latest known hashes

## Hardening tips

* Run as a low privilege user
* Mount watched paths read only where safe
* Store db and logs on a protected path
* Ship logs to a SIEM
* Review ignores often

## License

MIT
