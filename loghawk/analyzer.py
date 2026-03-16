import re
from collections import Counter

SQLI_PATTERNS = [r"union.*select", r"select.*from", r"drop.*table", r"'.*or.*'1'='1", r"--\s*$", r"xp_cmdshell"]
XSS_PATTERNS = [r"<script", r"javascript:", r"onerror=", r"onload=", r"alert\s*\(", r"document\.cookie"]
PATH_TRAVERSAL = [r"\.\./", r"\.\.\\", r"%2e%2e", r"/etc/passwd", r"/etc/shadow", r"win\.ini"]
SCANNER_AGENTS = ["nikto", "sqlmap", "nmap", "masscan", "dirbuster", "gobuster", "nuclei", "burpsuite", "acunetix"]

def check_threats_web(entry):
    threats = []
    path = entry.get('path', '').lower()
    agent = entry.get('agent', '').lower()
    status = entry.get('status', 0)
    for p in SQLI_PATTERNS:
        if re.search(p, path, re.IGNORECASE):
            threats.append(('SQLi Attempt', path[:80]))
            break
    for p in XSS_PATTERNS:
        if re.search(p, path, re.IGNORECASE):
            threats.append(('XSS Attempt', path[:80]))
            break
    for p in PATH_TRAVERSAL:
        if re.search(p, path, re.IGNORECASE):
            threats.append(('Path Traversal', path[:80]))
            break
    for scanner in SCANNER_AGENTS:
        if scanner in agent:
            threats.append(('Scanner Detected', agent[:60]))
            break
    if status == 400:
        threats.append(('Bad Request', path[:80]))
    return threats

def check_threats_auth(entry):
    threats = []
    msg = entry.get('message', '').lower()
    if 'failed password' in msg or 'authentication failure' in msg:
        ip_match = re.search(r'from (\S+)', msg)
        ip = ip_match.group(1) if ip_match else 'unknown'
        threats.append(('Failed Login', f"from {ip}"))
    if 'invalid user' in msg:
        user_match = re.search(r'invalid user (\S+)', msg)
        user = user_match.group(1) if user_match else 'unknown'
        threats.append(('Invalid User', user))
    if 'accepted password' in msg or 'accepted publickey' in msg:
        ip_match = re.search(r'from (\S+)', msg)
        ip = ip_match.group(1) if ip_match else 'unknown'
        threats.append(('Successful Login', f"from {ip}"))
    if 'sudo' in msg and 'command not allowed' in msg:
        threats.append(('Unauthorized Sudo', entry.get('message', '')[:60]))
    return threats

def analyze(entries, top=10):
    results = {
        'total': len(entries),
        'log_type': entries[0]['type'] if entries else 'unknown',
        'threats': [], 'top_ips': [], 'status_counts': {},
        'failed_logins': 0, 'successful_logins': 0,
        'brute_force_ips': [], 'scanner_ips': [],
    }
    ip_counter = Counter()
    path_counter = Counter()
    status_counter = Counter()
    failed_login_ips = Counter()
    threat_list = []
    for entry in entries:
        etype = entry.get('type')
        if etype == 'web':
            ip = entry.get('ip', '')
            ip_counter[ip] += 1
            path_counter[entry.get('path', '')] += 1
            status_counter[entry.get('status', 0)] += 1
            for ttype, detail in check_threats_web(entry):
                threat_list.append({'type': ttype, 'detail': detail, 'ip': ip, 'time': entry.get('time', '-')})
                if ttype == 'Scanner Detected':
                    results['scanner_ips'].append(ip)
        elif etype == 'auth':
            for ttype, detail in check_threats_auth(entry):
                threat_list.append({'type': ttype, 'detail': detail, 'ip': detail if 'from' in detail else '-', 'time': entry.get('time', '-')})
                if ttype == 'Failed Login':
                    ip_match = re.search(r'from (\S+)', detail)
                    if ip_match:
                        failed_login_ips[ip_match.group(1)] += 1
                    results['failed_logins'] += 1
                elif ttype == 'Successful Login':
                    results['successful_logins'] += 1
    results['brute_force_ips'] = [ip for ip, count in failed_login_ips.items() if count >= 5]
    results['threats'] = threat_list
    results['top_ips'] = ip_counter.most_common(top)
    results['status_counts'] = dict(status_counter)
    results['scanner_ips'] = list(set(results['scanner_ips']))
    return results
