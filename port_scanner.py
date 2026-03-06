#!/usr/bin/env python3
"""
╔══════════════════════════════════════════╗
║         PORT SCANNER  v1.0               ║
║   TCP Reconnaissance Tool — Python CLI   ║
╚══════════════════════════════════════════╝

Usage:
    python3 port_scanner.py
    python3 port_scanner.py --host 192.168.1.1 --mode common
    python3 port_scanner.py --host scanme.nmap.org --mode range --start 1 --end 1024
    python3 port_scanner.py --host example.com --mode single --port 443
    python3 port_scanner.py --host 10.0.0.1 --mode common --threads 100 --timeout 1.5 --output results.json
"""

import argparse
import ipaddress
import json
import os
import queue
import socket
import sys
import threading
import time
from collections import defaultdict
from datetime import datetime

# ─── ANSI Color Codes ─────────────────────────────────────────────────────────

RESET  = "\033[0m"
BOLD   = "\033[1m"
DIM    = "\033[2m"

# Foreground
GREEN  = "\033[38;2;0;255;157m"      # #00ff9d
CYAN   = "\033[38;2;0;180;216m"      # #00b4d8
RED    = "\033[38;2;255;77;109m"     # #ff4d6d
YELLOW = "\033[38;2;255;209;102m"    # #ffd166
GREY   = "\033[38;2;100;100;130m"
WHITE  = "\033[38;2;220;220;240m"
DKGREY = "\033[38;2;55;55;75m"

# Background for header
BG_DARK = "\033[48;2;13;13;26m"

def supports_color():
    return hasattr(sys.stdout, "isatty") and sys.stdout.isatty()

NO_COLOR = not supports_color()

def c(code, text):
    if NO_COLOR:
        return text
    return f"{code}{text}{RESET}"

# ─── Service Map ──────────────────────────────────────────────────────────────

COMMON_PORTS = [
    (21,    "FTP"),
    (22,    "SSH"),
    (23,    "Telnet"),
    (25,    "SMTP"),
    (53,    "DNS"),
    (80,    "HTTP"),
    (110,   "POP3"),
    (143,   "IMAP"),
    (443,   "HTTPS"),
    (445,   "SMB"),
    (3306,  "MySQL"),
    (3389,  "RDP"),
    (5432,  "PostgreSQL"),
    (6379,  "Redis"),
    (8080,  "HTTP-Alt"),
    (8443,  "HTTPS-Alt"),
    (27017, "MongoDB"),
]

SERVICE_MAP = dict(COMMON_PORTS)

EXTRA_SERVICES = {
    20: "FTP-Data", 69: "TFTP", 79: "Finger", 88: "Kerberos",
    111: "RPCBind", 119: "NNTP", 123: "NTP", 135: "MSRPC",
    137: "NetBIOS-NS", 138: "NetBIOS-DGM", 139: "NetBIOS-SSN",
    161: "SNMP", 162: "SNMP-Trap", 179: "BGP", 194: "IRC",
    389: "LDAP", 427: "SLP", 465: "SMTPS", 500: "ISAKMP",
    514: "Syslog", 515: "LPD", 543: "Kerberos-login",
    587: "SMTP-Submission", 631: "IPP", 636: "LDAPS",
    873: "rsync", 902: "VMware", 989: "FTPS-Data", 990: "FTPS",
    993: "IMAPS", 995: "POP3S", 1080: "SOCKS", 1194: "OpenVPN",
    1433: "MSSQL", 1521: "Oracle-DB", 1723: "PPTP",
    2049: "NFS", 2181: "ZooKeeper", 2375: "Docker",
    2376: "Docker-TLS", 3000: "Dev-Server", 4000: "Dev-Server",
    4444: "Metasploit", 5000: "Flask/UPnP", 5601: "Kibana",
    5672: "AMQP", 5900: "VNC", 5985: "WinRM-HTTP",
    5986: "WinRM-HTTPS", 6000: "X11", 6443: "Kubernetes-API",
    7077: "Spark", 8000: "HTTP-Dev", 8008: "HTTP-Alt2",
    8888: "Jupyter", 9000: "SonarQube/PHP-FPM",
    9092: "Kafka", 9200: "Elasticsearch", 9300: "Elasticsearch-Cluster",
    10250: "Kubelet", 11211: "Memcached", 15672: "RabbitMQ-Mgmt",
    27018: "MongoDB-Shard", 50070: "Hadoop-NameNode",
}

SERVICE_MAP.update(EXTRA_SERVICES)

def get_service(port):
    return SERVICE_MAP.get(port, "Unknown")

# ─── Core Scanner ─────────────────────────────────────────────────────────────

class ScanResult:
    __slots__ = ("port", "status", "service", "banner", "latency_ms")
    def __init__(self, port, status, service, banner="", latency_ms=0.0):
        self.port = port
        self.status = status
        self.service = service
        self.banner = banner
        self.latency_ms = latency_ms

def scan_port(host, port, timeout=1.0, grab_banner=True):
    """Attempt TCP connect; optionally grab a banner. Returns ScanResult."""
    t0 = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            latency = (time.monotonic() - t0) * 1000
            banner = ""
            if grab_banner:
                try:
                    sock.settimeout(0.5)
                    raw = sock.recv(256)
                    banner = raw.decode("utf-8", errors="replace").strip()[:80]
                except Exception:
                    pass
            return ScanResult(port, "open", get_service(port), banner, round(latency, 1))
    except socket.timeout:
        return ScanResult(port, "timeout", get_service(port))
    except ConnectionRefusedError:
        return ScanResult(port, "closed", get_service(port))
    except OSError:
        return ScanResult(port, "filtered", get_service(port))

class PortScanner:
    def __init__(self, host, ports, timeout=1.0, max_threads=150,
                 grab_banner=True, on_result=None, on_log=None):
        self.host = host
        self.ports = ports
        self.timeout = timeout
        self.max_threads = min(max_threads, len(ports), 500)
        self.grab_banner = grab_banner
        self.on_result = on_result or (lambda r: None)
        self.on_log = on_log or (lambda msg, t: None)
        self.results = []
        self._lock = threading.Lock()
        self._cancel = threading.Event()
        self._q = queue.Queue()

    def cancel(self):
        self._cancel.set()

    def _worker(self):
        while not self._cancel.is_set():
            try:
                port = self._q.get_nowait()
            except queue.Empty:
                break
            result = scan_port(self.host, port, self.timeout, self.grab_banner)
            with self._lock:
                self.results.append(result)
            self.on_result(result)
            self._q.task_done()

    def run(self):
        resolved = self._resolve()
        if not resolved:
            return []

        self.on_log(f"Target  : {self.host} ({resolved})", "info")
        self.on_log(f"Ports   : {len(self.ports)}", "info")
        self.on_log(f"Threads : {self.max_threads}", "info")
        self.on_log(f"Timeout : {self.timeout}s", "info")
        self.on_log(f"Started : {datetime.now().strftime('%H:%M:%S')}", "info")
        self.on_log("─" * 40, "dim")

        for p in self.ports:
            self._q.put(p)

        threads = [threading.Thread(target=self._worker, daemon=True)
                   for _ in range(self.max_threads)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.results.sort(key=lambda r: r.port)
        return self.results

    def _resolve(self):
        try:
            ip = socket.gethostbyname(self.host)
            return ip
        except socket.gaierror as e:
            self.on_log(f"Could not resolve host: {e}", "error")
            return None

# ─── Terminal UI ──────────────────────────────────────────────────────────────

def clear():
    os.system("cls" if os.name == "nt" else "clear")

def print_header():
    lines = [
        "",
        c(BOLD + GREEN, "  ██████╗  ██████╗ ██████╗ ████████╗    ███████╗ ██████╗ █████╗ ███╗   ██╗███╗   ██╗███████╗██████╗ "),
        c(GREEN,        "  ██╔══██╗██╔═══██╗██╔══██╗╚══██╔══╝    ██╔════╝██╔════╝██╔══██╗████╗  ██║████╗  ██║██╔════╝██╔══██╗"),
        c(GREEN,        "  ██████╔╝██║   ██║██████╔╝   ██║       ███████╗██║     ███████║██╔██╗ ██║██╔██╗ ██║█████╗  ██████╔╝"),
        c(CYAN,         "  ██╔═══╝ ██║   ██║██╔══██╗   ██║       ╚════██║██║     ██╔══██║██║╚██╗██║██║╚██╗██║██╔══╝  ██╔══██╗"),
        c(CYAN,         "  ██║     ╚██████╔╝██║  ██║   ██║       ███████║╚██████╗██║  ██║██║ ╚████║██║ ╚████║███████╗██║  ██║"),
        c(DIM + CYAN,   "  ╚═╝      ╚═════╝ ╚═╝  ╚═╝   ╚═╝       ╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝╚═╝  ╚═══╝╚══════╝╚═╝  ╚═╝"),
        "",
        c(DKGREY, "  TCP Reconnaissance Tool v1.0  ·  Real socket scanning  ·  Multi-threaded"),
        "",
    ]
    print("\n".join(lines))

def terminal_width():
    try:
        return min(os.get_terminal_size().columns, 100)
    except OSError:
        return 80

def print_divider(char="─", color=DKGREY):
    print(c(color, char * terminal_width()))

def status_colored(status):
    colors = {"open": GREEN, "closed": RED, "timeout": YELLOW, "filtered": GREY}
    labels = {"open": "OPEN    ", "closed": "CLOSED  ", "timeout": "TIMEOUT ", "filtered": "FILTERED"}
    return c(BOLD + colors.get(status, WHITE), labels.get(status, status.upper()))

def print_result_live(r, idx):
    status = status_colored(r.status)
    port_str = c(WHITE + BOLD, f"{r.port:<6}")
    svc_str  = c(CYAN, f"{r.service:<15}")
    lat_str  = c(DKGREY, f"{r.latency_ms:>6.1f}ms") if r.latency_ms else c(DKGREY, "       —")
    banner   = c(DKGREY, f"  ↳ {r.banner[:60]}") if r.banner else ""
    print(f"  {port_str} {status} {svc_str} {lat_str}{banner}")

def print_summary(results, host, elapsed):
    open_r    = [r for r in results if r.status == "open"]
    closed_r  = [r for r in results if r.status == "closed"]
    timeout_r = [r for r in results if r.status == "timeout"]
    filter_r  = [r for r in results if r.status == "filtered"]

    print()
    print_divider("═", GREEN)
    print()
    print(c(BOLD + WHITE, "  SCAN SUMMARY"))
    print()
    print(f"  {c(DKGREY,'Host     :')} {c(WHITE, host)}")
    print(f"  {c(DKGREY,'Ports    :')} {c(WHITE, str(len(results)))}")
    print(f"  {c(DKGREY,'Elapsed  :')} {c(WHITE, f'{elapsed:.2f}s')}")
    print()
    cols = [
        (GREEN,  "OPEN",     len(open_r)),
        (RED,    "CLOSED",   len(closed_r)),
        (YELLOW, "TIMEOUT",  len(timeout_r)),
        (GREY,   "FILTERED", len(filter_r)),
    ]
    for color, label, count in cols:
        bar = "█" * min(count, 40)
        print(f"  {c(color + BOLD, f'{label:<10}')} {c(color, bar)} {c(BOLD + color, str(count))}")
    print()

    if open_r:
        print(c(BOLD + GREEN, "  OPEN PORTS"))
        print()
        print(c(DKGREY, f"  {'PORT':<7} {'SERVICE':<16} {'LATENCY':<10} BANNER"))
        print_divider()
        for r in open_r:
            banner = c(DKGREY, r.banner[:50]) if r.banner else ""
            print(f"  {c(GREEN+BOLD, str(r.port)+'  '):<20}{c(CYAN, r.service):<24}{c(DKGREY, f'{r.latency_ms:.1f}ms'):<16}{banner}")
        print()
    else:
        print(c(DKGREY, "  No open ports found."))
        print()

    print_divider("═", GREEN)

def print_progress(done, total, start_time):
    pct = done / total if total else 0
    bar_w = 30
    filled = int(bar_w * pct)
    bar = c(GREEN, "█" * filled) + c(DKGREY, "░" * (bar_w - filled))
    elapsed = time.monotonic() - start_time
    rate = done / elapsed if elapsed > 0 else 0
    eta = (total - done) / rate if rate > 0 else 0
    sys.stdout.write(
        f"\r  [{bar}] {c(WHITE, f'{pct*100:5.1f}%')}  "
        f"{c(DKGREY, f'{done}/{total} ports  {rate:.0f}/s  ETA {eta:.0f}s')}   "
    )
    sys.stdout.flush()

# ─── Interactive Menu ─────────────────────────────────────────────────────────

def prompt(label, default="", validator=None):
    d = f" [{c(DKGREY, default)}]" if default else ""
    while True:
        val = input(f"  {c(CYAN, '›')} {c(WHITE, label)}{d}: ").strip()
        if not val and default:
            val = default
        if validator is None:
            return val
        try:
            return validator(val)
        except ValueError as e:
            print(f"  {c(RED, '✗')} {e}")

def choose(label, options, default=0):
    print(f"\n  {c(WHITE + BOLD, label)}")
    for i, (key, desc) in enumerate(options):
        mark = c(GREEN, "●") if i == default else c(DKGREY, "○")
        print(f"  {mark} {c(GREEN if i==default else GREY, f'[{i+1}]')} {c(WHITE, key):<12} {c(DKGREY, desc)}")
    while True:
        raw = input(f"\n  {c(CYAN, '›')} Choice [{c(DKGREY, str(default+1))}]: ").strip()
        if not raw:
            return default
        try:
            idx = int(raw) - 1
            if 0 <= idx < len(options):
                return idx
        except ValueError:
            pass
        print(c(RED, f"  Enter 1–{len(options)}"))

def validate_host(val):
    if not val:
        raise ValueError("Host cannot be empty")
    return val

def validate_port(val):
    try:
        p = int(val)
        if not 1 <= p <= 65535:
            raise ValueError
        return p
    except ValueError:
        raise ValueError("Enter a port number between 1 and 65535")

def validate_threads(val):
    try:
        t = int(val)
        if not 1 <= t <= 500:
            raise ValueError
        return t
    except ValueError:
        raise ValueError("Enter a thread count between 1 and 500")

def validate_timeout(val):
    try:
        t = float(val)
        if not 0.1 <= t <= 30:
            raise ValueError
        return t
    except ValueError:
        raise ValueError("Enter a timeout between 0.1 and 30 seconds")

def interactive_menu():
    clear()
    print_header()
    print_divider()
    print()

    host = prompt("Target host/IP", "scanme.nmap.org", validate_host)

    mode_idx = choose("Scan mode", [
        ("common", f"Top {len(COMMON_PORTS)} well-known ports"),
        ("range",  "Custom port range (max 10 000)"),
        ("single", "Single port"),
    ])
    modes = ["common", "range", "single"]
    mode = modes[mode_idx]

    ports = []
    if mode == "common":
        ports = [p for p, _ in COMMON_PORTS]
    elif mode == "single":
        p = prompt("Port number", "80", validate_port)
        ports = [p]
    else:
        start = prompt("Start port", "1",    validate_port)
        end   = prompt("End port",   "1024", validate_port)
        if start > end:
            start, end = end, start
        ports = list(range(start, min(end + 1, start + 10000)))

    print()
    threads = prompt("Threads", "150", validate_threads)
    timeout = prompt("Timeout (seconds)", "1.0", validate_timeout)
    banner_idx = choose("Grab service banners?", [("yes", "Slower but more info"), ("no", "Faster")], default=0)
    grab_banner = banner_idx == 0

    save_path = input(f"\n  {c(CYAN,'›')} {c(WHITE,'Save results to JSON (leave blank to skip)')}: ").strip()

    return host, ports, int(threads), float(timeout), grab_banner, save_path or None

# ─── Export ───────────────────────────────────────────────────────────────────

def save_results(results, host, elapsed, path):
    data = {
        "host": host,
        "scan_time": datetime.now().isoformat(),
        "elapsed_seconds": round(elapsed, 2),
        "summary": {
            "total": len(results),
            "open":     sum(1 for r in results if r.status == "open"),
            "closed":   sum(1 for r in results if r.status == "closed"),
            "timeout":  sum(1 for r in results if r.status == "timeout"),
            "filtered": sum(1 for r in results if r.status == "filtered"),
        },
        "results": [
            {
                "port": r.port, "status": r.status,
                "service": r.service, "banner": r.banner,
                "latency_ms": r.latency_ms,
            }
            for r in results
        ],
    }
    with open(path, "w") as f:
        json.dump(data, f, indent=2)
    print(f"\n  {c(GREEN,'✓')} Results saved to {c(WHITE+BOLD, path)}")

# ─── CLI Args ─────────────────────────────────────────────────────────────────

def build_parser():
    p = argparse.ArgumentParser(
        description="TCP Port Scanner — real socket-based scanning",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    p.add_argument("--host",     default=None,  help="Target host or IP")
    p.add_argument("--mode",     choices=["common","range","single"], default=None)
    p.add_argument("--port",     type=int,   default=80,    help="Port for single mode")
    p.add_argument("--start",    type=int,   default=1,     help="Start of range")
    p.add_argument("--end",      type=int,   default=1024,  help="End of range")
    p.add_argument("--threads",  type=int,   default=150,   help="Concurrent threads")
    p.add_argument("--timeout",  type=float, default=1.0,   help="Socket timeout (s)")
    p.add_argument("--no-banner", action="store_true",      help="Skip banner grabbing")
    p.add_argument("--output",   default=None,              help="Save JSON results to file")
    return p

# ─── Main ─────────────────────────────────────────────────────────────────────

def run(host, ports, threads, timeout, grab_banner, save_path):
    clear()
    print_header()
    print_divider()

    log_lines = []
    results_live = []
    lock = threading.Lock()
    done_count = [0]
    start_time = time.monotonic()

    def on_log(msg, typ):
        color = {
            "info": DKGREY, "error": RED, "dim": DKGREY,
        }.get(typ, DKGREY)
        log_lines.append(c(color, f"  {msg}"))

    def on_result(r):
        with lock:
            done_count[0] += 1
            results_live.append(r)
            if r.status == "open":
                # Print above progress line
                sys.stdout.write("\r" + " " * 80 + "\r")
                print_result_live(r, len(results_live))
            print_progress(done_count[0], len(ports), start_time)

    print()
    for line in [
        f"  {c(DKGREY,'Target  :')} {c(WHITE+BOLD, host)}",
        f"  {c(DKGREY,'Ports   :')} {c(WHITE, str(len(ports)))}",
        f"  {c(DKGREY,'Threads :')} {c(WHITE, str(threads))}",
        f"  {c(DKGREY,'Timeout :')} {c(WHITE, str(timeout)+'s')}",
        f"  {c(DKGREY,'Banners :')} {c(WHITE, 'yes' if grab_banner else 'no')}",
        f"  {c(DKGREY,'Started :')} {c(WHITE, datetime.now().strftime('%H:%M:%S'))}",
    ]:
        print(line)
    print()
    print_divider()
    print(f"  {c(DKGREY,'PORT')}   {c(DKGREY,'STATUS    ')} {c(DKGREY,'SERVICE')}         {c(DKGREY,'LATENCY')}")
    print_divider()

    scanner = PortScanner(
        host=host, ports=ports, timeout=timeout,
        max_threads=threads, grab_banner=grab_banner,
        on_result=on_result, on_log=on_log,
    )

    try:
        results = scanner.run()
    except KeyboardInterrupt:
        print(f"\n\n  {c(YELLOW,'⚠')}  Scan cancelled by user.")
        results = scanner.results

    elapsed = time.monotonic() - start_time
    sys.stdout.write("\n")
    print_summary(results, host, elapsed)

    if save_path:
        save_results(results, host, elapsed, save_path)

    return results

def main():
    parser = build_parser()
    args = parser.parse_args()

    try:
        if args.host and args.mode:
            # Non-interactive CLI mode
            if args.mode == "common":
                ports = [p for p, _ in COMMON_PORTS]
            elif args.mode == "single":
                ports = [args.port]
            else:
                s, e = args.start, args.end
                ports = list(range(s, min(e + 1, s + 10000)))
            run(args.host, ports, args.threads, args.timeout,
                not args.no_banner, args.output)
        else:
            # Interactive menu
            host, ports, threads, timeout, grab_banner, save_path = interactive_menu()
            print()
            print_divider()
            print(f"\n  {c(GREEN, '▶')} {c(BOLD + WHITE, 'Starting scan...')}\n")
            time.sleep(0.5)
            run(host, ports, threads, timeout, grab_banner, save_path)
    except KeyboardInterrupt:
        print(f"\n\n  {c(YELLOW, '⚠')}  Interrupted.")
        sys.exit(0)

if __name__ == "__main__":
    main()
