from textual.app import App, ComposeResult
from textual.widgets import Header, Footer, Input, Button, DataTable, Static, TabbedContent, TabPane
from textual.containers import Horizontal
from textual.binding import Binding
from textual import work
import sys, os, time

sys.path.insert(0, '/opt/loghawk')
from loghawk.parser import parse_log, parse_apache, parse_auth, detect_format
from loghawk.analyzer import analyze, check_threats_web, check_threats_auth

THREAT_LABEL = {
    'SQLi Attempt':'[!] SQLi','XSS Attempt':'[!] XSS','Path Traversal':'[!] Path Traversal',
    'Scanner Detected':'[~] Scanner','Failed Login':'[x] Failed Login',
    'Invalid User':'[?] Invalid User','Successful Login':'[+] Login OK',
    'Unauthorized Sudo':'[!] Sudo Abuse','Bad Request':'[-] Bad Request',
}

class LogHawkTUI(App):
    CSS = """
    Screen { background: $surface; }
    #title { content-align: center middle; color: $accent; text-style: bold; height: 3; border: solid $accent; margin: 1 2; }
    #input-row { height: 5; margin: 0 2; align: center middle; }
    #log-input { width: 55%; margin-right: 1; }
    #scan-btn { width: 12; margin-right: 1; }
    #watch-btn { width: 14; margin-right: 1; }
    #stop-btn { width: 10; }
    #status-bar { height: 3; margin: 0 2; padding: 0 2; border: solid $panel; content-align: left middle; color: $text-muted; }
    #stats-row { height: 5; margin: 0 2; }
    .stat-box { border: solid $panel; content-align: center middle; margin: 0 1; padding: 0 2; }
    TabbedContent { margin: 0 2; height: 1fr; }
    DataTable { height: 1fr; }
    #brute-label { color: $error; margin: 1 2; text-style: bold; }
    #watch-indicator { color: $success; text-style: bold; content-align: center middle; height: 1; margin: 0 2; }
    """
    BINDINGS = [Binding("q","quit","Quit"), Binding("r","clear","Clear"), Binding("w","toggle_watch","Watch")]

    def __init__(self):
        super().__init__()
        self._watch_active = False
        self._watch_file = ""
        self._last_size = 0
        self._watch_timer = None
        self._log_format = 'auto'

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        yield Static("LogHawk  v1.0  —  Log Analyzer & Threat Detector", id="title")
        with Horizontal(id="input-row"):
            yield Input(placeholder="Log file path (e.g. /tmp/live.log)", id="log-input")
            yield Button("Analyze", id="scan-btn", variant="primary")
            yield Button("Watch Live", id="watch-btn", variant="success")
            yield Button("Stop", id="stop-btn", variant="error")
        yield Static("ready — Analyze for full report  |  Watch Live for real-time monitoring", id="status-bar")
        yield Static("", id="watch-indicator")
        with Horizontal(id="stats-row"):
            yield Static("entries: —", id="total-box", classes="stat-box")
            yield Static("threats: —", id="threats-box", classes="stat-box")
            yield Static("failed logins: —", id="logins-box", classes="stat-box")
            yield Static("risk: —", id="risk-box", classes="stat-box")
        with TabbedContent():
            with TabPane("Threats", id="tab-threats"):
                yield DataTable(id="threats-table")
            with TabPane("Top IPs", id="tab-ips"):
                yield DataTable(id="ips-table")
            with TabPane("Status Codes", id="tab-status"):
                yield DataTable(id="status-table")
            with TabPane("Brute Force / Scanners", id="tab-brute"):
                yield Static("", id="brute-label")
        yield Footer()

    def on_mount(self):
        t = self.query_one("#threats-table", DataTable)
        t.add_columns("TYPE", "IP / SOURCE", "DETAIL", "TIME")
        t.cursor_type = "row"
        ip = self.query_one("#ips-table", DataTable)
        ip.add_columns("IP", "REQUESTS")
        ip.cursor_type = "row"
        st = self.query_one("#status-table", DataTable)
        st.add_columns("STATUS", "COUNT")
        st.cursor_type = "row"

    def on_button_pressed(self, event: Button.Pressed):
        if event.button.id == "scan-btn": self.run_analysis()
        elif event.button.id == "watch-btn": self.start_watch()
        elif event.button.id == "stop-btn": self.stop_watch()

    def on_input_submitted(self, event): self.run_analysis()

    def action_clear(self):
        self.stop_watch()
        self.query_one("#log-input", Input).value = ""
        self.query_one("#status-bar", Static).update("ready — enter a log file path")
        self.query_one("#watch-indicator", Static).update("")
        self.query_one("#total-box", Static).update("entries: —")
        self.query_one("#threats-box", Static).update("threats: —")
        self.query_one("#logins-box", Static).update("failed logins: —")
        self.query_one("#risk-box", Static).update("risk: —")
        self.query_one("#threats-table", DataTable).clear()
        self.query_one("#ips-table", DataTable).clear()
        self.query_one("#status-table", DataTable).clear()
        self.query_one("#brute-label", Static).update("")

    def action_toggle_watch(self):
        if self._watch_active: self.stop_watch()
        else: self.start_watch()

    def run_analysis(self):
        logfile = self.query_one("#log-input", Input).value.strip()
        if not logfile:
            self.query_one("#status-bar", Static).update("please enter a log file path"); return
        if not os.path.exists(logfile):
            self.query_one("#status-bar", Static).update(f"file not found: {logfile}"); return
        self.query_one("#status-bar", Static).update(f"analyzing {logfile}...")
        self._do_analyze(logfile)

    @work(thread=True)
    def _do_analyze(self, logfile: str):
        try:
            entries = parse_log(logfile, 'auto')
            if not entries:
                self.call_from_thread(self.query_one("#status-bar", Static).update, "no entries found"); return
            results = analyze(entries, top=20)
            self.call_from_thread(self._update_ui, results, logfile)
        except Exception as e:
            self.call_from_thread(self.query_one("#status-bar", Static).update, f"error: {e}")

    def start_watch(self):
        logfile = self.query_one("#log-input", Input).value.strip()
        if not logfile:
            self.query_one("#status-bar", Static).update("please enter a log file path"); return
        if not os.path.exists(logfile):
            self.query_one("#status-bar", Static).update(f"file not found: {logfile}"); return
        self._watch_file = logfile
        self._last_size = os.path.getsize(logfile)
        self._watch_active = True
        with open(logfile, 'r', errors='ignore') as f:
            lines = f.readlines()
        self._log_format = detect_format(lines)
        self.query_one("#status-bar", Static).update(f"watching: {os.path.basename(logfile)}  |  format: {self._log_format}  |  [R] to stop")
        self.query_one("#watch-indicator", Static).update("● LIVE — monitoring for new entries...")
        self._do_analyze(logfile)
        self._watch_timer = self.set_interval(2, self._poll_log)

    def stop_watch(self):
        if self._watch_timer:
            self._watch_timer.stop()
            self._watch_timer = None
        self._watch_active = False
        self.query_one("#watch-indicator", Static).update("")
        self.query_one("#status-bar", Static).update("watch stopped")

    def _poll_log(self):
        if not self._watch_active or not self._watch_file: return
        try:
            current_size = os.path.getsize(self._watch_file)
            if current_size > self._last_size:
                with open(self._watch_file, 'r', errors='ignore') as f:
                    f.seek(self._last_size)
                    new_lines = f.readlines()
                self._last_size = current_size
                if new_lines: self._process_new_lines(new_lines)
        except Exception as e:
            self.query_one("#status-bar", Static).update(f"error: {e}")

    def _process_new_lines(self, new_lines):
        fmt = self._log_format
        new_entries = parse_apache(new_lines) if fmt in ('apache','nginx') else parse_auth(new_lines)
        if not new_entries: return
        threats_found = []
        for entry in new_entries:
            if entry['type'] == 'web':
                for ttype, detail in check_threats_web(entry):
                    threats_found.append({'type':ttype,'detail':detail,'ip':entry.get('ip','-'),'time':entry.get('time','-')})
            elif entry['type'] == 'auth':
                for ttype, detail in check_threats_auth(entry):
                    threats_found.append({'type':ttype,'detail':detail,'ip':detail if 'from' in detail else '-','time':entry.get('time','-')})
        t = self.query_one("#threats-table", DataTable)
        if threats_found:
            for th in threats_found:
                t.add_row(f"[NEW] {THREAT_LABEL.get(th['type'], th['type'])}", th['ip'], th['detail'][:50], th['time'])
            self.query_one("#threats-box", Static).update(f"threats: {t.row_count}")
            self.query_one("#watch-indicator", Static).update(f"● LIVE — {len(threats_found)} new threat(s) at {time.strftime('%H:%M:%S')}")
        else:
            self.query_one("#watch-indicator", Static).update(f"● LIVE — {len(new_entries)} line(s) at {time.strftime('%H:%M:%S')} — clean")

    def _update_ui(self, results, logfile):
        threats = results['threats']
        threat_count = len(threats)
        risk = "HIGH" if threat_count > 5 else "MEDIUM" if threat_count > 0 else "LOW"
        log_type = results['log_type']

        if not self._watch_active:
            self.query_one("#status-bar", Static).update(f"done: {os.path.basename(logfile)}  |  format: {log_type}")
        self.query_one("#total-box", Static).update(f"entries: {results['total']}")
        self.query_one("#threats-box", Static).update(f"threats: {threat_count}")
        self.query_one("#logins-box", Static).update(f"failed logins: {results['failed_logins']}")
        self.query_one("#risk-box", Static).update(f"risk: {risk}")

        # threats table — show all, no dedup
        t = self.query_one("#threats-table", DataTable)
        t.clear()
        for th in threats:
            t.add_row(THREAT_LABEL.get(th['type'], th['type']), th['ip'], th['detail'][:50], th['time'])

        # top IPs — show for both web and auth
        ip_table = self.query_one("#ips-table", DataTable)
        ip_table.clear()
        if results['top_ips']:
            for addr, count in results['top_ips']:
                ip_table.add_row(addr, str(count))
        else:
            # for auth logs, count IPs from threats manually
            from collections import Counter
            ip_counter = Counter()
            for th in threats:
                raw_ip = th['ip'].replace('from ', '').strip()
                if raw_ip and raw_ip != '-':
                    ip_counter[raw_ip] += 1
            for addr, count in ip_counter.most_common(20):
                ip_table.add_row(addr, str(count))

        # status codes — web only
        st = self.query_one("#status-table", DataTable)
        st.clear()
        if results['status_counts']:
            for code, count in sorted(results['status_counts'].items()):
                st.add_row(str(code), str(count))
        else:
            st.add_row("N/A", "auth log — no HTTP status codes")

        # brute force + scanners
        brute = results['brute_force_ips']
        scanner = results['scanner_ips']
        failed = results['failed_logins']
        successful = results['successful_logins']
        brute_text = f"failed logins: {failed}   successful logins: {successful}\n\n"
        if brute:
            brute_text += "BRUTE FORCE IPs (5+ failed attempts):\n" + "\n".join(f"  * {ip}" for ip in brute) + "\n"
        else:
            brute_text += "no brute force detected\n"
        if scanner:
            brute_text += "\nSCANNERS DETECTED:\n" + "\n".join(f"  * {ip}" for ip in scanner)
        self.query_one("#brute-label", Static).update(brute_text)

def main():
    app = LogHawkTUI()
    app.run()

if __name__ == "__main__":
    main()
