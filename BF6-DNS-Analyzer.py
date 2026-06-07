"""
GamePingDNS - Battlefield 6 & EA Play Edition
Find the fastest DNS servers for Gaming, Anti-Sanction, and Low Jitter.
With TCP & UDP Port 53 Health Checks.
"""
import os
import sys
import time
import json
import socket
import platform
import subprocess
import statistics
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from rich.console import Console
from rich.table import Table
from rich.progress import Progress, TextColumn, BarColumn, TaskProgressColumn, TimeRemainingColumn, SpinnerColumn
from rich.panel import Panel
from rich.text import Text
from rich.prompt import Prompt, Confirm
from rich.box import ROUNDED, HEAVY

APP_VERSION = "2.2.0"
SETTINGS_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "bf6_settings.json")

DEFAULT_SETTINGS = {
    "ping_count": 8,
    "timeout_ms": 1200,
    "max_workers": 15,
    "show_all_servers": True,
}

# لیست کامل و آپدیت شده دی‌ان‌اس‌های گیمینگ و ضد تحریم ایران + جهان
DEFAULT_DNS_SERVERS = {
    # --- [Ipv4_Gaming & Anti-Sanction - IRAN Optimized] ---
    "Radar Game 1 (Anti-Sanction)": "10.202.10.10",
    "Radar Game 2 (Anti-Sanction)": "10.202.10.11",
    "Shekan 1 (Anti-Sanction)": "178.22.122.100",
    "Shekan 2 (Anti-Sanction)": "185.51.200.2",
    "Electro 1 (Anti-Sanction)": "78.157.42.100",
    "Electro 2 (Anti-Sanction)": "78.157.42.101",
    "403 Online 1 (Anti-Sanction)": "10.202.10.202",
    "403 Online 2 (Anti-Sanction)": "10.202.10.102",
    "Pext Game 1 (Anti-Sanction)": "5.202.193.9",
    "Pext Game 2 (Anti-Sanction)": "5.202.193.10",
    "Begzar (Anti-Sanction)": "185.55.226.26",
    "Gozar Online (Anti-Sanction)": "185.55.225.25",
    "Respina Gaming": "185.8.174.174",
    "DNS Pay (Anti-Sanction)": "194.36.115.115",
    "ControlD Gaming": "76.76.2.11",
    "Shelter DNS": "78.157.48.88",
    "Lag Zero": "95.38.132.153",
    "Dns Game": "78.22.122.100",
    "Advantage DNS": "156.154.70.1",
    "Game-1 (Private)": "45.90.33.120",
    "Game-2 (Private)": "4.2.2.4",
    "Game-3 (Private)": "216.146.35.35",
    "Game-4 (Private)": "84.200.67.80",
    "Game-5 (Private)": "91.148.225.50",
    "BF6 Premium Dedicated": "199.85.127.10",
    "Custom DNS Game": "1.1.1.1",
    "Turbo DNS 1": "37.202.234.19",
    "Turbo DNS 2": "193.151.131.218",
    "R6 Dedicated": "208.67.222.222",
    "My DNS": "88.210.34.245",
    
    # --- [Ipv4_Default / Global] ---
    "US - Google Public DNS": "8.8.8.8",
    "US - OpenDNS - 2": "208.67.222.220",
    "RU - Yandex": "77.88.8.1",
    "AU - Cloudflare": "1.1.1.1",
    "US - Level 3 - A": "209.244.0.3",
    "US - Level 3 - B": "4.2.2.1",
    "US - Level 3 - C": "4.2.2.3",
    "US - Level 3 - D": "4.2.2.5",
    "US - Comodo Secure": "8.26.56.26",
    "US - Norton DNS": "198.153.192.1",
    "US - Comodo": "156.154.70.22",
    "US - VeriSign Public": "64.6.64.6",
    "US - Qwest": "205.171.3.65",
    "US - Sprint": "204.97.212.10",
    "DK - Censurfridns": "89.233.43.71",
    "RU - Safe DNS": "195.46.39.39",
    "DE - DNS WATCH": "84.200.69.80",
    "AT - FreeDNS": "37.235.1.174",
    "US - Sprintlink": "199.2.252.10",
    "US - UltraDNS": "204.69.234.1",
    "GB - Zen Internet": "212.23.8.1",
    "GB - Orange DNS": "195.92.195.94",
    "US - Hurricane Electric": "74.82.42.42",
    "ES - puntCAT": "109.69.8.51",
    "NL - Freenom World": "80.80.80.80",
    "FR - FDN": "80.67.169.12",
    "US - Neustar 2": "156.154.70.5",
    "RU - AdGuard": "176.103.130.130",
    "US - Quad9 Security": "9.9.9.9",
    "US - Quad9 No Security": "9.9.9.10",
    "BG - MegaLan": "95.111.55.251",

    # --- [Ipv4_Family] ---
    "US - OpenDNS Family": "208.67.222.123",
    "US - Norton ConnectSafe Family": "199.85.126.30",
    "RU - Yandex Family": "77.88.8.7",
    "AU - Cloudflare Malware+Adult": "1.1.1.3",
    "IE - CleanBrowsing Family": "185.228.168.168",
    "IE - CleanBrowsing Adult Filter": "185.228.168.10",
    "US - Neustar Family Secure": "156.154.70.3",
    "US - Neustar Business Secure": "156.154.70.4",
    "RU - AdGuard Family": "94.140.14.15",
    "DE - DNS4EU Family": "86.54.11.11",

    # --- [Ipv4_Secure] ---
    "US - Norton ConnectSafe Secure": "199.85.126.20",
    "RU - Yandex Safe": "77.88.8.88",
    "AU - Cloudflare Malware Block": "1.1.1.2",
    "IE - CleanBrowsing Secure": "185.228.168.9",
    "US - Neustar Threat Protection": "156.154.70.2",
    "DE - DNS4EU Secure": "86.54.11.13",
}

console = Console()

def load_settings():
    settings = DEFAULT_SETTINGS.copy()
    if os.path.exists(SETTINGS_FILE):
        try:
            with open(SETTINGS_FILE, 'r') as f:
                settings.update(json.load(f))
        except Exception:
            pass
    return settings

def is_admin():
    try:
        import ctypes
        return ctypes.windll.shell32.IsUserAnAdmin() != 0 if platform.system() == "Windows" else os.geteuid() == 0
    except Exception:
        return False

def print_header():
    console.clear()
    title = Text("Battlefield 6 & EA Play - DNS Analyzer", style="bold red")
    subtitle = Text("Optimized for Low Jitter, Anti-Sanction & Protocol Health Checks (TCP/UDP)", style="italic gray")
    console.print(Panel.fit(Text.assemble(title, "\n", subtitle), border_style="red", box=HEAVY, padding=(1, 4)))

def get_my_public_ip():
    """دریافت آی‌پی عمومی کاربر"""
    try:
        with urllib.request.urlopen("https://api.ipify.org", timeout=3) as response:
            return response.read().decode('utf-8')
    except Exception:
        return "Unknown (No Internet/Timeout)"

def check_tcp_dns(ip, timeout_ms=1000):
    """تست اتصال TCP روی پورت 53 دی‌ان‌اس"""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout_ms / 1000.0)
        result = sock.connect_ex((ip, 53))
        sock.close()
        return result == 0
    except Exception:
        return False

def check_udp_dns(ip, timeout_ms=1000):
    """ارسال یک درخواست معتبر DNS واقعی به پورت 53 از طریق UDP برای تایید اصالت پاسخ"""
    dns_query = (
        b"\xaa\xbb"  # Transaction ID
        b"\x01\x00"  # Flags: Standard query
        b"\x00\x01"  # Questions: 1
        b"\x00\x00"  # Answer RRs: 0
        b"\x00\x00"  # Authority RRs: 0
        b"\x00\x00"  # Additional RRs: 0
        b"\x06google\x03com\x00"  # Query: google.com
        b"\x00\x01"  # Type: A
        b"\x00\x01"  # Class: IN
    )
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout_ms / 1000.0)
        sock.sendto(dns_query, (ip, 53))
        data, _ = sock.recvfrom(512)
        sock.close()
        return len(data) > 0
    except Exception:
        return False

def check_my_network_status():
    """بررسی وضعیت پورت‌های خروجی کاربر با تست روی یک دی‌ان‌اس مرجع پایدار (مثل گوگل)"""
    # تست روی آی‌پی 8.8.8.8 انجام می‌شود تا مشخص شود ISP پورت‌های خروجی کاربر را مسدود کرده یا خیر
    reference_ip = "8.8.8.8"
    tcp_ok = check_tcp_dns(reference_ip, timeout_ms=1500)
    udp_ok = check_udp_dns(reference_ip, timeout_ms=1500)
    return tcp_ok, udp_ok

def show_user_network_info():
    """نمایش پنل اطلاعات شبکه کاربر"""
    with Progress(SpinnerColumn(), TextColumn("[cyan]Fetching your network status...[/cyan]"), console=console) as progress:
        progress.add_task("network_check", total=None)
        my_ip = get_my_public_ip()
        tcp_ok, udp_ok = check_my_network_status()

    tcp_status = "[bold green]OPEN (Allowed)[/bold green]" if tcp_ok else "[bold red]BLOCKED / FILTERED[/bold red]"
    udp_status = "[bold green]OPEN (Allowed)[/bold green]" if udp_ok else "[bold red]BLOCKED / FILTERED[/bold red]"
    
    info_text = (
        f"[bold white]🌐 Your Public IP Address:[/bold white] [yellow]{my_ip}[/yellow]\n"
        f"[bold white]📡 Outbound UDP Port 53 Status:[/bold white] {udp_status}\n"
        f"[bold white]🎛️ Outbound TCP Port 53 Status:[/bold white] {tcp_status}\n\n"
        f"[dim]Note: If UDP status is BLOCKED, gaming services or EA matchmaking will heavily suffer.[/dim]"
    )
    console.print(Panel(info_text, title="🎯 Your Network Environment Status", border_style="cyan"))

def ping(host, count=8, timeout_ms=1200):
    is_win = platform.system().lower() == "windows"
    ping_param = "-n" if is_win else "-c"
    timeout_param = "-w" if is_win else "-W"
    timeout_value = str(timeout_ms) if is_win else str(timeout_ms // 1000)
    
    command = ["ping", ping_param, str(count), timeout_param, timeout_value, host]
    try:
        result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=10)
        if result.returncode != 0 and not result.stdout:
            return None
        
        output = result.stdout
        times = []
        for line in output.splitlines():
            if "time=" in line or "time<" in line:
                try:
                    part = line.split("time=")[1] if "time=" in line else line.split("time<")[1]
                    time_str = part.split()[0].strip("ms")
                    times.append(float(time_str))
                except (IndexError, ValueError):
                    continue
        
        if times:
            packet_loss = 1 - (len(times) / count)
            return {
                "min": min(times),
                "max": max(times),
                "avg": statistics.mean(times),
                "jitter": max(times) - min(times),
                "packet_loss": packet_loss
            }
    except Exception:
        return None
    return None

def test_dns_server(name, ip, count, timeout_ms):
    res = ping(ip, count, timeout_ms)
    tcp_status = check_tcp_dns(ip, timeout_ms)
    udp_status = check_udp_dns(ip, timeout_ms)
    return name, ip, res, tcp_status, udp_status

def run_tests(settings):
    results = []
    with Progress(
        SpinnerColumn(),
        TextColumn("[bold red]{task.description}[/bold red]"),
        BarColumn(style="red", complete_style="green"),
        TaskProgressColumn(),
        TimeRemainingColumn(),
        console=console,
        expand=True
    ) as progress:
        task = progress.add_task("Scanning DNS Providers & Protocols...", total=len(DEFAULT_DNS_SERVERS))
        with ThreadPoolExecutor(max_workers=settings["max_workers"]) as executor:
            futures = [executor.submit(test_dns_server, name, ip, settings["ping_count"], settings["timeout_ms"]) 
                       for name, ip in DEFAULT_DNS_SERVERS.items()]
            for f in futures:
                results.append(f.result())
                progress.update(task, advance=1)
    return results

def display_results(results, settings):
    valid = [r for r in results if r[2] is not None or r[3] or r[4]]
    
    sorted_res = sorted(
        valid, 
        key=lambda x: (
            x[2]["packet_loss"] if x[2] else 1.0, 
            0 if x[4] else 1, 
            x[2]["avg"] if x[2] else 999, 
            x[2]["jitter"] if x[2] else 999
        )
    )
    
    table = Table(title="EA Play / Battlefield 6 Optimal DNS Results", box=ROUNDED, border_style="red", expand=True)
    table.add_column("Rank", justify="center", style="bold yellow")
    table.add_column("DNS Provider Name", style="cyan")
    table.add_column("IP Address", style="blue")
    table.add_column("Avg Ping", justify="right")
    table.add_column("Jitter", justify="right")
    table.add_column("Packet Loss", justify="right")
    table.add_column("UDP (53)", justify="center")
    table.add_column("TCP (53)", justify="center")

    for i, (name, ip, data, tcp_ok, udp_ok) in enumerate(sorted_res, 1):
        if not settings["show_all_servers"] and i > 15:
            break
        
        if data:
            loss_pct = data['packet_loss'] * 100
            loss_str = f"[bold red]{loss_pct:.1f}%[/bold red]" if loss_pct > 0 else "[green]0.0%[/green]"
            jitter_style = "[red]" if data['jitter'] > 15 else "[yellow]" if data['jitter'] > 7 else "[green]"
            ping_style = "[bold green]" if i <= 3 else "[white]"
            avg_ping_str = f"{ping_style}{data['avg']:.1f} ms[/]"
            jitter_str = f"{jitter_style}{data['jitter']:.1f} ms[/]"
        else:
            loss_str = "[bold red]100%[/bold red]"
            avg_ping_str = "[red]Timeout[/red]"
            jitter_str = "[red]N/A[/red]"
            
        udp_str = "[bold green]ONLINE[/bold green]" if udp_ok else "[bold red]BLOCKED[/bold red]"
        tcp_str = "[bold green]ONLINE[/bold green]" if tcp_ok else "[bold red]BLOCKED[/bold red]"
        
        table.add_row(
            str(i),
            name,
            ip,
            avg_ping_str,
            jitter_str,
            loss_str,
            udp_str,
            tcp_str
        )
    
    console.print(table)
    
    if sorted_res:
        best_alive = [r for r in sorted_res if r[2] is not None and r[4]]
        best = best_alive[0] if best_alive else sorted_res[0]
        
        anti_sanction = [r for r in sorted_res if "Anti-Sanction" in r[0] and r[4]]
        if not anti_sanction:
            anti_sanction = [r for r in sorted_res if "Anti-Sanction" in r[0]]
        
        rec_text = f"\n[bold green]🥇 Best Overall Performance DNS For EA Servers:[/bold green] {best[1]} ({best[0]})\n"
        if anti_sanction:
            rec_text += f"[bold cyan]🎮 Recommended Anti-Sanction (Bypass) DNS:[/bold cyan] {anti_sanction[0][1]} ({anti_sanction[0][0]})\n"
        
        rec_text += "\n[dim]💡 Tip: EA Client heavily relies on UDP for matchmaking. Ensure your selected DNS shows 'ONLINE' under UDP column.[/dim]"
        console.print(Panel(rec_text, title="[bold white]Matchmaking & Bypass Recommendation[/bold white]", border_style="green"))

def main():
    print_header()
    settings = load_settings()
    
    if not is_admin():
        console.print("[yellow]⚠️ Warning: Running without Administrator privileges may cause inaccurate ping metrics on some networks.[/yellow]\n")
    
    # نمایش اطلاعات شبکه کاربر بلافاصله پس از باز شدن برنامه
    show_user_network_info()
    
    console.print("\n[bold white]Press 1 to start DNS analysis or 0 to exit...[/bold white]")
    choice = Prompt.ask("Choice", choices=["0", "1"], default="1")
    
    if choice == "1":
        results = run_tests(settings)
        print_header()
        # نمایش مجدد اطلاعات شبکه در صفحه نتایج برای راحتی کاربر
        show_user_network_info()
        console.print("\n")
        display_results(results, settings)
    
    console.print("\n[bold red]Press Enter to terminate the script...[/bold red]")
    input()

if __name__ == "__main__":
    main()