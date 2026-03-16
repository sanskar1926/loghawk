import click
from rich.console import Console
from loghawk.parser import parse_log
from loghawk.analyzer import analyze
from loghawk.display import show_banner, show_results
console = Console()
@click.command()
@click.argument('logfile')
@click.option('--type', 'log_type', default='auto', type=click.Choice(['auto', 'apache', 'nginx', 'auth', 'syslog']), help='Log format')
@click.option('--top', default=10, help='Show top N IPs')
@click.option('--threats-only', is_flag=True, help='Show only threats')
def main(logfile, log_type, top, threats_only):
    """LogHawk - Log Analyzer & Threat Detector

    Examples:

      loghawk /var/log/auth.log

      loghawk access.log --type apache

      loghawk access.log --threats-only
    """
    show_banner()
    console.print(f"[dim]file:[/] {logfile}   [dim]format:[/] {log_type}\n")
    try:
        entries = parse_log(logfile, log_type)
    except FileNotFoundError:
        console.print(f"[red]file not found: {logfile}[/]")
        return
    except Exception as e:
        console.print(f"[red]error: {e}[/]")
        return
    if not entries:
        console.print("[dim]no log entries found[/]")
        return
    results = analyze(entries, top)
    show_results(results, threats_only)
if __name__ == '__main__':
    main()
