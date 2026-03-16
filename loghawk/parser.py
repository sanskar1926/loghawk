import re

APACHE_PATTERN = re.compile(
    r'(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] '
    r'"(?P<method>\S+)? (?P<path>\S+)? \S+?" '
    r'(?P<status>\d{3}) (?P<size>\S+)'
    r'(?: "(?P<referer>[^"]*)" "(?P<agent>[^"]*)")?'
)
AUTH_PATTERN = re.compile(
    r'(?P<month>\w+)\s+(?P<day>\d+) (?P<time>\S+) \S+ (?P<service>\S+?)(?:\[\d+\])?: (?P<message>.+)'
)

def detect_format(lines):
    for line in lines[:20]:
        if APACHE_PATTERN.match(line):
            return 'apache'
        if re.match(r'\w+ +\d+ \d+:\d+:\d+ \S+ sshd', line):
            return 'auth'
        if re.match(r'\w+ +\d+ \d+:\d+:\d+', line):
            return 'syslog'
    return 'unknown'

def parse_apache(lines):
    entries = []
    for line in lines:
        m = APACHE_PATTERN.match(line)
        if m:
            entries.append({
                'type': 'web',
                'ip': m.group('ip'),
                'time': m.group('time'),
                'method': m.group('method') or '-',
                'path': m.group('path') or '-',
                'status': int(m.group('status')),
                'size': m.group('size'),
                'agent': m.group('agent') or '-',
                'raw': line.strip()
            })
    return entries

def parse_auth(lines):
    entries = []
    for line in lines:
        m = AUTH_PATTERN.match(line)
        if m:
            entries.append({
                'type': 'auth',
                'service': m.group('service'),
                'message': m.group('message'),
                'time': f"{m.group('month')} {m.group('day')} {m.group('time')}",
                'raw': line.strip()
            })
    return entries

def parse_log(filepath, log_type='auto'):
    with open(filepath, 'r', errors='ignore') as f:
        lines = f.readlines()
    if log_type == 'auto':
        log_type = detect_format(lines)
    if log_type in ('apache', 'nginx'):
        return parse_apache(lines)
    elif log_type == 'auth':
        return parse_auth(lines)
    else:
        result = parse_apache(lines)
        if result:
            return result
        return parse_auth(lines)
