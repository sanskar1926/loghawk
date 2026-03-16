from rich.console import Console
from rich.table import Table
console = Console()
THREAT_COLORS = {
    'SQLi Attempt': 'red', 'XSS Attempt': 'red', 'Path Traversal': 'red',
    'Scanner Detected': 'yellow', 'Failed Login': 'yellow', 'Invalid User': 'yellow',
    'Successful Login': 'green', 'Unauthorized Sudo': 'red', 'Bad Request': 'dim',
}
def show_banner():
    console.print("\n[bold white]LogHawk[/] [dim]v1.0 — log analyzer & threat detector[/]\n")
def show_results(results, threats_only=False):
    log_type = results['log_type']
    threats = results['threats']
    console.print(f"[dim]total entries:[/] {results['total']}   [dim]threats found:[/] {len(threats)}\n")
    if results['brute_force_ips']:
        console.print("[red]brute force detected from:[/]")
        for ip in results['brute_force_ips']:
            console.print(f"  [red]{ip}[/]")
        console.print()
    if results['scanner_ips']:
        console.print("[yellow]scanners/crawlers detected:[/]")
        for ip in results['scanner_ips']:
            console.print(f"  [yellow]{ip}[/]")
        console.print()
    if log_type == 'auth':
        console.print(f"[dim]failed logins:[/] [red]{results['failed_logins']}[/]   [dim]successful logins:[/] [green]{results['successful_logins']}[/]\n")
    if threats:
        table = Table(show_header=True, header_style="bold", box=None, padding=(0, 2))
        table.add_column("THREAT", style="red")
        table.add_column("IP / SOURCE")
        table.add_column("DETAIL", style="dim")
        table.add_column("TIME", style="dim")
        seen = set()
        for t in threats:
            key = (t['type'], t['ip'])
            if key in seen:
                continue
            seen.add(key)
            color = THREAT_COLORS.get(t['type'], 'white')
            table.add_row(f"[{color}]{t['type']}[/]", t['ip'], t['detail'][:60], t['time'])
        console.print(table)
        console.print()
    if threats_only:
        return
    if results['top_ips'] and log_type == 'web':
        console.print("[dim]top IPs by request count:[/]")
        table = Table(show_header=True, header_style="bold", box=None, padding=(0, 2))
        table.add_column("IP", style="cyan")
        table.add_column("REQUESTS")
        for ip, count in results['top_ips']:
            table.add_row(ip, str(count))
        console.print(table)
        console.print()
    if results['status_counts']:
        console.print("[dim]HTTP status codes:[/]")
        table = Table(show_header=True, header_style="bold", box=None, padding=(0, 2))
        table.add_column("STATUS")
        table.add_column("COUNT")
        for status, count in sorted(results['status_counts'].items()):
            color = "green" if status < 400 else "red" if status >= 500 else "yellow"
            table.add_row(f"[{color}]{status}[/]", str(count))
        console.print(table)
        console.print()
    threat_count = len(set((t['type'], t['ip']) for t in threats))
    risk = "HIGH" if threat_count > 5 else "MEDIUM" if threat_count > 0 else "LOW"
    risk_color = "red" if risk == "HIGH" else "yellow" if risk == "MEDIUM" else "green"
    console.print(f"[dim]──────────────────────────────────[/]")
    console.print(f"  entries analyzed : {results['total']}")
    console.print(f"  unique threats   : {threat_count}")
    console.print(f"  risk level       : [{risk_color}]{risk}[/]")
    console.print(f"[dim]──────────────────────────────────[/]\n")
