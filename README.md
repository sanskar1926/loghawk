# LogHawk

A fast, minimal log analyzer and real-time threat detector for web servers and Linux systems.

## Features

- Detects SQLi, XSS, Path Traversal attacks in web logs
- Detects brute force SSH attacks and invalid users
- Identifies scanners like Nikto, sqlmap, Burpsuite
- Real-time log monitoring (Watch Live mode)
- Interactive TUI with 4 tabs: Threats, Top IPs, Status Codes, Brute Force
- Supports Apache, Nginx, auth, and syslog formats

## Installation
```bash
git clone https://github.com/sanskar1926/loghawk
cd loghawk
pip3 install -e . --break-system-packages
```

## Usage
```bash
# CLI
loghawk /var/log/auth.log
loghawk /var/log/apache2/access.log --threats-only

# Interactive TUI
python3 loghawk_tui.py
```

## Author
Sanskar — MIT Arts Commerce & Science College
