#!/usr/bin/env python3
"""
lan_scout.py — Curses LAN scanner (ping + ports + hostname + MAC/vendor)

Now with:
- Background scan thread (UI stays responsive while scanning)
- Legend bar, sort modes, selectable rows, details pane
- Mouse wheel scroll (1 line per notch)
- Click-to-select (mouse left click)
- MAC vendor lookup via online API (optional) + local JSON cache

Keys
- q : quit
- r : rescan immediately
- s : cycle sort mode
- ↑/↓ : move selection
- PgUp/PgDn : jump selection
- Home/End : top/bottom
- Mouse wheel : scroll 1 line
- Mouse click : select row
"""

from __future__ import annotations

import argparse
import concurrent.futures as futures
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

# ----------------------------
# Port → icon/name mapping
# ----------------------------
PORT_ICONS: Dict[int, Tuple[str, str]] = {
    22: ("🔑", "ssh"),
    23: ("📟", "telnet"),
    53: ("🧠", "dns"),
    80: ("🌐", "http"),
    443: ("🔒", "https"),
    445: ("🗄️", "smb"),
    139: ("🪪", "netbios"),
    3389: ("🖥️", "rdp"),
    5900: ("🖱️", "vnc"),
    1883: ("📡", "mqtt"),
    8123: ("🏠", "homeassistant"),
    8080: ("🌐", "http-alt"),
    8443: ("🔒", "https-alt"),
    3306: ("🛢️", "mysql"),
    5432: ("🛢️", "postgres"),
    1433: ("🛢️", "mssql"),
    666: ("👹", "doom"),
}

DEFAULT_PORTS = [22, 80, 443, 445, 3389, 5900, 8123, 1883, 8080, 8443, 53, 23, 666]

SORT_MODES = ["recent", "ip", "hostname", "ports"]


LOGO_HAT_SIGNAL = [
    "        ▃████▃          ▂ ▃ ▄ ▅",
    "     ███░░░░░░███▃         ",
    "   ██░░░░░░░░░░░░██   LAN ",
    "  ██████████████████  SCOUT",
]


# ----------------------------
# Curses safe drawing helpers
# ----------------------------
def _safe_addnstr(win, y: int, x: int, s: str, attr: int = 0) -> None:
    """Safely add text without crashing on small terminals/last-column writes."""
    try:
        h, w = win.getmaxyx()
        if y < 0 or y >= h:
            return
        if x < 0 or x >= w:
            return
        if w <= 1:
            return
        maxw = max(0, (w - 1) - x)  # keep 1-col margin
        if maxw <= 0:
            return
        out = s[:maxw]
        if attr:
            win.addnstr(y, x, out, maxw, attr)
        else:
            win.addnstr(y, x, out, maxw)
    except Exception:
        return


def _clip(s: str, width: int) -> str:
    """Clip with ellipsis when there is room; pads to width."""
    if width <= 0:
        return ""
    if len(s) <= width:
        return s.ljust(width)
    if width <= 1:
        return s[:width]
    return (s[: width - 1] + "…")


def _s(s: Optional[str]) -> str:
    return s or ""


# ----------------------------
# Vendor cache + online lookup
# ----------------------------
def _norm_mac(mac: str) -> str:
    """Normalize MAC to aa:bb:cc:dd:ee:ff (best-effort)."""
    mac = mac.strip().lower()
    mac = re.sub(r"[^0-9a-f]", "", mac)
    if len(mac) < 12:
        return ""
    mac = mac[:12]
    return ":".join(mac[i : i + 2] for i in range(0, 12, 2))


def _mac_to_oui(mac: str) -> str:
    """Return OUI as 6 hex chars (aabbcc)."""
    nm = _norm_mac(mac)
    if not nm:
        return ""
    return nm.replace(":", "")[:6]


def load_vendor_cache(path: str) -> Dict[str, str]:
    """
    Cache format: { "aabbcc": "Vendor Name", ... }
    """
    try:
        if not path:
            return {}
        if not os.path.exists(path):
            return {}
        with open(path, "r", encoding="utf-8") as f:
            obj = json.load(f)
        if isinstance(obj, dict):
            out: Dict[str, str] = {}
            for k, v in obj.items():
                if isinstance(k, str) and isinstance(v, str) and re.fullmatch(r"[0-9a-f]{6}", k.lower()):
                    out[k.lower()] = v
            return out
    except Exception:
        return {}
    return {}


def save_vendor_cache(path: str, cache: Dict[str, str]) -> None:
    try:
        if not path:
            return
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(cache, f, indent=2, sort_keys=True, ensure_ascii=False)
        os.replace(tmp, path)
    except Exception:
        # best-effort
        return


def vendor_lookup_macvendors(mac: str, timeout_s: float = 1.2) -> Optional[str]:
    """
    MACVendors: GET https://api.macvendors.com/<mac> returns vendor string or 404.
    """
    nm = _norm_mac(mac)
    if not nm:
        return None
    url = f"https://api.macvendors.com/{nm}"
    req = urllib.request.Request(url, method="GET", headers={"User-Agent": "lan_scout/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            if resp.status != 200:
                return None
            text = resp.read().decode("utf-8", errors="replace").strip()
            # Some APIs return empty on miss; treat as None
            return text or None
    except urllib.error.HTTPError as e:
        # 404 not found, 429 rate-limit, etc.
        return None
    except Exception:
        return None


# ----------------------------
# Neighbor / ARP helpers
# ----------------------------
def read_proc_arp() -> Dict[str, str]:
    """Read /proc/net/arp and return ip -> mac (Linux)."""
    arp: Dict[str, str] = {}
    path = "/proc/net/arp"
    if not os.path.exists(path):
        return arp
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            lines = f.read().splitlines()
        for line in lines[1:]:
            parts = line.split()
            if len(parts) >= 4:
                ip = parts[0]
                mac = parts[3].lower()
                if re.match(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$", mac):
                    arp[ip] = mac
    except Exception:
        pass
    return arp


def refresh_ip_neigh() -> None:
    """Nudge neighbor table to populate ARP entries (safe to fail)."""
    if shutil.which("ip") is None:
        return
    try:
        subprocess.run(["ip", "neigh", "show"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    except Exception:
        pass


# ----------------------------
# Network scan primitives
# ----------------------------
def ping_ip(ip: str, timeout_s: float = 1.0) -> Optional[float]:
    """Ping once; return RTT in ms if alive else None."""
    ping_bin = shutil.which("ping")
    if ping_bin is None:
        return None
    cmd = [ping_bin, "-c", "1", "-W", str(int(max(1, round(timeout_s)))), "-n", ip]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if p.returncode != 0:
            return None
        m = re.search(r"time[=<]\s*([\d.]+)\s*ms", p.stdout)
        if m:
            return float(m.group(1))
        return 0.0
    except Exception:
        return None


def tcp_port_open(ip: str, port: int, timeout_s: float = 0.35) -> bool:
    """TCP connect scan."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout_s)
            return s.connect_ex((ip, port)) == 0
    except Exception:
        return False


def reverse_dns(ip: str) -> Optional[str]:
    """Best-effort reverse DNS lookup (run in thread pool)."""
    try:
        name, _, _ = socket.gethostbyaddr(ip)
        return name
    except Exception:
        return None


# ----------------------------
# Data model
# ----------------------------
@dataclass
class HostResult:
    ip: str
    alive: bool = False
    rtt_ms: Optional[float] = None
    hostname: Optional[str] = None
    mac: Optional[str] = None
    vendor: Optional[str] = None
    open_ports: List[int] = field(default_factory=list)
    last_seen: float = 0.0


# ----------------------------
# Scanner helpers
# ----------------------------
def parse_ports(s: str) -> List[int]:
    s = s.strip().lower()
    if s in ("default", "common", "top"):
        return list(DEFAULT_PORTS)

    ports: List[int] = []
    for chunk in s.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            a, b = chunk.split("-", 1)
            a_i, b_i = int(a), int(b)
            if a_i > b_i:
                a_i, b_i = b_i, a_i
            ports.extend(range(a_i, b_i + 1))
        else:
            ports.append(int(chunk))

    seen = set()
    out: List[int] = []
    for p in ports:
        if 1 <= p <= 65535 and p not in seen:
            seen.add(p)
            out.append(p)
    return out


def iter_ips(cidr: str, limit: Optional[int] = None) -> List[str]:
    net = ipaddress.ip_network(cidr, strict=False)
    ips = [str(ip) for ip in net.hosts()]
    if limit is not None:
        return ips[: max(0, limit)]
    return ips


def scan_once(
    ips: List[str],
    ports: List[int],
    ping_timeout: float,
    port_timeout: float,
    max_workers: int,
    do_reverse_dns: bool,
) -> Dict[str, HostResult]:
    """One scan; return alive hosts (mac set, vendor resolved later via cache/API)."""
    results: Dict[str, HostResult] = {}

    refresh_ip_neigh()

    # 1) Ping
    with futures.ThreadPoolExecutor(max_workers=max_workers) as ex:
        ping_futs = {ex.submit(ping_ip, ip, ping_timeout): ip for ip in ips}
        for fut in futures.as_completed(ping_futs):
            ip = ping_futs[fut]
            try:
                rtt = fut.result()
            except Exception:
                rtt = None
            if rtt is not None:
                hr = results.get(ip) or HostResult(ip=ip)
                hr.alive = True
                hr.rtt_ms = rtt
                hr.last_seen = time.time()
                results[ip] = hr

    alive_ips = list(results.keys())

    # 2) Ports
    if alive_ips and ports:
        with futures.ThreadPoolExecutor(max_workers=max_workers) as ex:
            port_futs = {
                ex.submit(tcp_port_open, ip, port, port_timeout): (ip, port)
                for ip in alive_ips
                for port in ports
            }
            for fut in futures.as_completed(port_futs):
                ip, port = port_futs[fut]
                try:
                    ok = bool(fut.result())
                except Exception:
                    ok = False
                if ok:
                    results[ip].open_ports.append(port)

    # 3) DNS
    if do_reverse_dns and alive_ips:
        with futures.ThreadPoolExecutor(max_workers=max_workers) as ex:
            dns_futs = {ex.submit(reverse_dns, ip): ip for ip in alive_ips}
            for fut in futures.as_completed(dns_futs):
                ip = dns_futs[fut]
                try:
                    name = fut.result()
                except Exception:
                    name = None
                if name:
                    results[ip].hostname = name

    # 4) MAC (no vendor yet)
    arp = read_proc_arp()
    for ip, hr in results.items():
        mac = arp.get(ip)
        if mac:
            hr.mac = mac

    for hr in results.values():
        hr.open_ports = sorted(set(hr.open_ports))

    return results


# ----------------------------
# Background scan worker
# ----------------------------
@dataclass
class ScanStats:
    scan_count: int = 0
    last_scan_started: float = 0.0
    last_scan_ended: float = 0.0
    in_progress: bool = False
    last_error: Optional[str] = None
    vendor_lookups: int = 0
    vendor_cache_hits: int = 0


def scan_worker(
    stop_evt: threading.Event,
    trigger_evt: threading.Event,
    lock: threading.Lock,
    host_state: Dict[str, HostResult],
    stats: ScanStats,
    vendor_cache: Dict[str, str],
    vendor_cache_path: str,
    args,
    ips: List[str],
    ports: List[int],
) -> None:
    next_due = 0.0
    vendor_dirty = False
    last_flush = 0.0

    def maybe_flush(force: bool = False) -> None:
        nonlocal vendor_dirty, last_flush
        if not vendor_cache_path:
            vendor_dirty = False
            return
        now = time.time()
        if force or (vendor_dirty and (now - last_flush) >= args.vendor_flush_interval):
            save_vendor_cache(vendor_cache_path, vendor_cache)
            vendor_dirty = False
            last_flush = now

    while not stop_evt.is_set():
        now = time.time()
        due = (now >= next_due)
        triggered = trigger_evt.is_set()

        if not due and not triggered:
            # periodic cache flush even if no scans
            maybe_flush(force=False)
            stop_evt.wait(0.1)
            continue

        trigger_evt.clear()

        with lock:
            stats.in_progress = True
            stats.last_error = None
            stats.last_scan_started = time.time()

        try:
            found = scan_once(
                ips=ips,
                ports=ports,
                ping_timeout=args.ping_timeout,
                port_timeout=args.port_timeout,
                max_workers=max(4, args.workers),
                do_reverse_dns=not args.no_dns,
            )
            ended = time.time()

            with lock:
                # merge/update
                for ip, hr in found.items():
                    host_state[ip] = hr

                # expire
                if args.ttl > 0:
                    cutoff = time.time() - args.ttl
                    remove = [ip for ip, hr in host_state.items() if hr.last_seen < cutoff]
                    for ip in remove:
                        host_state.pop(ip, None)

                stats.scan_count += 1
                stats.last_scan_ended = ended
                stats.in_progress = False

            # Vendor enrichment (outside lock for network I/O; re-lock to apply)
            if not args.no_vendor:
                # Build list of MACs needing vendor
                with lock:
                    todo: List[Tuple[str, str]] = []
                    for ip, hr in host_state.items():
                        if not hr.mac:
                            continue
                        if hr.vendor:
                            continue
                        oui = _mac_to_oui(hr.mac)
                        if not oui:
                            continue
                        if oui in vendor_cache:
                            stats.vendor_cache_hits += 1
                            # apply immediately
                            hr.vendor = vendor_cache.get(oui)
                        else:
                            todo.append((ip, hr.mac))

                # Do online lookups with simple rate limiting
                if args.vendor_api and todo:
                    min_gap = 1.0 / max(0.1, float(args.vendor_rps))
                    last_req = 0.0

                    for ip, mac in todo:
                        if stop_evt.is_set():
                            break

                        # Re-check in case someone else filled it
                        oui = _mac_to_oui(mac)
                        if not oui:
                            continue

                        with lock:
                            if oui in vendor_cache:
                                # already filled
                                hr = host_state.get(ip)
                                if hr and not hr.vendor:
                                    hr.vendor = vendor_cache.get(oui)
                                continue

                        # RPS throttle
                        now2 = time.time()
                        wait = (last_req + min_gap) - now2
                        if wait > 0:
                            stop_evt.wait(min(wait, 0.5))
                        last_req = time.time()

                        vendor: Optional[str] = None
                        if args.vendor_api == "macvendors":
                            vendor = vendor_lookup_macvendors(mac, timeout_s=args.vendor_timeout)

                        if vendor:
                            with lock:
                                vendor_cache[oui] = vendor
                                hr = host_state.get(ip)
                                if hr:
                                    hr.vendor = vendor
                                stats.vendor_lookups += 1
                            vendor_dirty = True
                            maybe_flush(force=False)

            # Flush cache at end of scan
            maybe_flush(force=False)

        except Exception as e:
            with lock:
                stats.in_progress = False
                stats.last_error = f"{type(e).__name__}: {e}"
                stats.last_scan_ended = time.time()

        next_due = time.time() + float(args.interval)

    # final flush
    try:
        if vendor_cache_path:
            save_vendor_cache(vendor_cache_path, vendor_cache)
    except Exception:
        pass






# ----------------------------
# Curses UI
# ----------------------------
def curses_main(stdscr, args) -> None:
    import curses

    curses.curs_set(0)
    curses.use_default_colors()
    stdscr.nodelay(True)
    stdscr.keypad(True)

    # Mouse support (wheel + click)
    try:
        curses.mousemask(curses.ALL_MOUSE_EVENTS | curses.REPORT_MOUSE_POSITION)
        curses.mouseinterval(0)
    except Exception:
        pass

    curses.start_color()
    curses.init_pair(1, curses.COLOR_GREEN, -1)    # alive
    curses.init_pair(2, curses.COLOR_RED, -1)      # errors
    curses.init_pair(3, curses.COLOR_CYAN, -1)     # headers
    curses.init_pair(4, curses.COLOR_YELLOW, -1)   # ports
    curses.init_pair(5, curses.COLOR_MAGENTA, -1)  # host/vendor
    curses.init_pair(6, curses.COLOR_WHITE, -1)    # normal
    
    curses.init_pair(8, curses.COLOR_GREEN, -1)   # scout green
    curses.init_pair(9, curses.COLOR_CYAN, -1)    # accent


    ips = iter_ips(args.range, args.limit)
    ports = parse_ports(args.ports)

    icon_for_port = {p: PORT_ICONS[p][0] for p in PORT_ICONS}
    name_for_port = {p: PORT_ICONS[p][1] for p in PORT_ICONS}



    def draw_hat_with_text_highlight(stdscr, lines, y_offset=1, x_offset=1):
        h, w = stdscr.getmaxyx()
        logo_h = len(lines)
        logo_w = max(len(l) for l in lines)
        start_y = max(0, (h - 1) - y_offset - logo_h)
        start_x = max(0, (w - 1) - x_offset - logo_w)

        for i, line in enumerate(lines):
            y = start_y + i
            if y >= h - 1:
                break

            if "LAN" in line or "SCOUT" in line:
                _safe_addnstr(
                    stdscr, y, start_x, line,
                    curses.color_pair(9) | curses.A_BOLD
                )
            else:
                _safe_addnstr(
                    stdscr, y, start_x, line,
                    curses.color_pair(8) | curses.A_DIM
                )



    def format_ports(port_list: List[int]) -> str:
        if not port_list:
            return ""
        parts = []
        for p in port_list:
            icon = icon_for_port.get(p, "•")
            parts.append(f"{icon}{p}")
        return " ".join(parts)

    def sort_key(hr: HostResult, mode: str) -> Tuple:
        ipn = int(ipaddress.ip_address(hr.ip))
        if mode == "recent":
            return (-hr.last_seen, ipn)
        if mode == "ip":
            return (ipn, -hr.last_seen)
        if mode == "hostname":
            hn = (_s(hr.hostname)).lower()
            return (0 if hn else 1, hn, ipn)
        if mode == "ports":
            return (-len(hr.open_ports), ipn)
        return (-hr.last_seen, ipn)

    def build_legend_text(scanned_ports: List[int], max_items: int = 10) -> str:
        items = []
        for p in scanned_ports:
            if p in PORT_ICONS:
                icon, name = PORT_ICONS[p]
                items.append(f"{icon}{p}={name}")
        seen = set()
        cleaned = []
        for it in items:
            if it not in seen:
                seen.add(it)
                cleaned.append(it)
        if len(cleaned) > max_items:
            cleaned = cleaned[:max_items] + ["…"]
        return "Legend: " + "  ".join(cleaned) if cleaned else "Legend: (no known service icons in current port list)"

    # Shared state (updated by background thread)
    lock = threading.Lock()
    host_state: Dict[str, HostResult] = {}
    stats = ScanStats()

    vendor_cache_path = os.path.expanduser(args.vendor_cache) if args.vendor_cache else ""
    vendor_cache: Dict[str, str] = load_vendor_cache(vendor_cache_path)

    stop_evt = threading.Event()
    trigger_evt = threading.Event()

    worker = threading.Thread(
        target=scan_worker,
        name="scan_worker",
        daemon=True,
        args=(stop_evt, trigger_evt, lock, host_state, stats, vendor_cache, vendor_cache_path, args, ips, ports),
    )
    worker.start()
    trigger_evt.set()  # initial scan ASAP

    # UI state
    sort_mode_idx = SORT_MODES.index(args.sort) if args.sort in SORT_MODES else 0
    selected_ip: Optional[str] = None
    scroll = 0
    freeze_selection_follow_until = 0.0  # timestamp; while now < this, don't ensure_visible()


    # Column layout
    X_IP, W_IP = 0, 16
    X_RTT, W_RTT = 16, 8
    X_HOST, W_HOST = 24, 28
    X_MAC, W_MAC = 52, 20
    X_VEN, W_VEN = 72, 24
    X_PORTS = 96

    # Layout snapshot for click-to-select
    layout = {"list_top_y": 4, "list_h": 10, "scroll": 0}

    def clamp_selection(rows: List[HostResult]) -> None:
        nonlocal selected_ip
        # Do NOT auto-select anything.
        # Only clear selection if it no longer exists.
        if selected_ip is None:
            return
        if selected_ip not in {r.ip for r in rows}:
            selected_ip = None


    def move_selection(rows: List[HostResult], delta: int) -> None:
        nonlocal selected_ip
        if not rows:
            return
        ips_list = [r.ip for r in rows]
        if selected_ip not in ips_list:
            selected_ip = ips_list[0]
            return
        i = ips_list.index(selected_ip)
        i2 = max(0, min(len(ips_list) - 1, i + delta))
        selected_ip = ips_list[i2]

    def ensure_visible(rows: List[HostResult], list_height: int) -> None:
        nonlocal scroll
        if not rows or selected_ip is None:
            scroll = 0
            return
        ips_list = [r.ip for r in rows]
        if selected_ip not in ips_list:
            scroll = 0
            return
        idx = ips_list.index(selected_ip)
        if idx < scroll:
            scroll = idx
        elif idx >= scroll + list_height:
            scroll = max(0, idx - list_height + 1)

    def scroll_by(rows_len: int, delta: int) -> None:
        nonlocal scroll
        if rows_len <= 0:
            scroll = 0
            return
        scroll = max(0, min(rows_len - 1, scroll + delta))

    try:
        while True:
            # Non-blocking input
            ch = -1
            try:
                ch = stdscr.getch()
            except Exception:
                ch = -1

            # Snapshot state for rendering
            with lock:
                mode = SORT_MODES[sort_mode_idx]
                rows = list(host_state.values())
                st = ScanStats(
                    scan_count=stats.scan_count,
                    last_scan_started=stats.last_scan_started,
                    last_scan_ended=stats.last_scan_ended,
                    in_progress=stats.in_progress,
                    last_error=stats.last_error,
                    vendor_lookups=stats.vendor_lookups,
                    vendor_cache_hits=stats.vendor_cache_hits,
                )

            rows.sort(key=lambda r: sort_key(r, mode))
            clamp_selection(rows)

            # Handle keypresses
            if ch != -1:
            
                if ch in (curses.KEY_UP, curses.KEY_DOWN, curses.KEY_PPAGE, curses.KEY_NPAGE, curses.KEY_HOME, curses.KEY_END):
                    freeze_selection_follow_until = 0.0

            
                if ch in (ord("q"), ord("Q")):
                    return
                if ch in (ord("r"), ord("R")):
                    trigger_evt.set()
                if ch in (ord("s"), ord("S")):
                    sort_mode_idx = (sort_mode_idx + 1) % len(SORT_MODES)

                if ch == curses.KEY_UP:
                    move_selection(rows, -1)
                elif ch == curses.KEY_DOWN:
                    move_selection(rows, 1)
                elif ch == curses.KEY_PPAGE:
                    move_selection(rows, -(args.page_step))
                elif ch == curses.KEY_NPAGE:
                    move_selection(rows, args.page_step)
                elif ch == curses.KEY_HOME:
                    if rows:
                        selected_ip = rows[0].ip
                elif ch == curses.KEY_END:
                    if rows:
                        selected_ip = rows[-1].ip
                elif ch == curses.KEY_MOUSE:
                    try:
                        _id, mx, my, _z, bstate = curses.getmouse()

                        if bstate & getattr(curses, "BUTTON4_PRESSED", 0):
                            scroll_by(len(rows), -1)  # 1 line
                            freeze_selection_follow_until = time.time() + 0.75
                        elif bstate & getattr(curses, "BUTTON5_PRESSED", 0):
                            scroll_by(len(rows), 1)   # 1 line
                            freeze_selection_follow_until = time.time() + 0.75

                        # Middle click clears selection
                        mid_mask = (
                            getattr(curses, "BUTTON2_CLICKED", 0)
                            | getattr(curses, "BUTTON2_PRESSED", 0)
                            | getattr(curses, "BUTTON2_RELEASED", 0)
                        )
                        if bstate & mid_mask:
                            selected_ip = None
                            freeze_selection_follow_until = 0.0


                        # click-to-select
                        click_mask = (
                            getattr(curses, "BUTTON1_CLICKED", 0)
                            | getattr(curses, "BUTTON1_PRESSED", 0)
                            | getattr(curses, "BUTTON1_RELEASED", 0)
                        )
                        if bstate & click_mask:
                            list_top_y = layout["list_top_y"]
                            list_h = layout["list_h"]
                            if list_top_y <= my < list_top_y + list_h:
                                idx = layout["scroll"] + (my - list_top_y)
                                if 0 <= idx < len(rows):
                                    selected_ip = rows[idx].ip
                                    freeze_selection_follow_until = 0.0
                    except Exception:
                        pass

            # Draw
            stdscr.erase()
            h, w = stdscr.getmaxyx()

            title = " LAN Scout — ping + ports + hostname + MAC/vendor "
            _safe_addnstr(stdscr, 0, 0, title.ljust(w), curses.color_pair(3) | curses.A_BOLD)

            scan_ms = int((st.last_scan_ended - st.last_scan_started) * 1000) if st.last_scan_ended else 0
            scan_state = "SCANNING…" if st.in_progress else f"{scan_ms}ms"
            err_txt = f"  ERROR: {st.last_error}" if st.last_error else ""
            vendor_txt = ""
            if args.vendor_api and not args.no_vendor:
                vendor_txt = f"  Vendor: {args.vendor_api} (hits {st.vendor_cache_hits}, net {st.vendor_lookups})"
            header2 = (
                f"Range: {args.range}  Hosts: {len(ips)}  Ports: {len(ports)}  "
                f"Interval: {args.interval:.1f}s  Last scan: {scan_state}  "
                f"Sort: {mode} (s)  Rescan: (r)  Quit: (q){vendor_txt}{err_txt}"
            )
            _safe_addnstr(
                stdscr,
                1,
                0,
                header2.ljust(w),
                (curses.color_pair(2) | curses.A_BOLD) if st.last_error else curses.color_pair(6),
            )

            legend = build_legend_text(ports, max_items=args.legend_items)
            _safe_addnstr(stdscr, 2, 0, legend.ljust(w), curses.color_pair(6))

            # Split: list + details
            list_header_y = 3
            list_top_y = 4
            detail_h = max(6, min(args.detail_height, h - list_top_y - 2))
            list_h = max(1, (h - 1) - list_top_y - detail_h)

            # store layout for click handler
            layout["list_top_y"] = list_top_y
            layout["list_h"] = list_h

            headers = (
                _clip("IP", W_IP)
                + _clip("RTT", W_RTT)
                + _clip("HOSTNAME", W_HOST)
                + _clip("MAC", W_MAC)
                + _clip("VENDOR", W_VEN)
                + "OPEN PORTS"
            )
            _safe_addnstr(stdscr, list_header_y, 0, headers, curses.color_pair(3) | curses.A_BOLD)

            # Only auto-scroll to keep the selection visible when follow-selection is enabled.
            if selected_ip is not None and time.time() >= freeze_selection_follow_until:
                ensure_visible(rows, list_h)


            # Keep scroll in bounds
            if rows:
                scroll = max(0, min(scroll, max(0, len(rows) - 1)))
            else:
                scroll = 0
            layout["scroll"] = scroll

            visible = rows[scroll : scroll + list_h]
            for i, hr in enumerate(visible):
                y = list_top_y + i
                ip_s = hr.ip
                rtt_s = ("%.1fms" % hr.rtt_ms) if (hr.rtt_ms is not None) else ""
                host_s = _s(hr.hostname)
                mac_s = _s(hr.mac)
                ven_s = _s(hr.vendor)
                ports_s = format_ports(hr.open_ports)

                ip_col = _clip(ip_s, W_IP)
                rtt_col = _clip(rtt_s, W_RTT)
                host_col = _clip(host_s, W_HOST)
                mac_col = _clip(mac_s, W_MAC)
                ven_col = _clip(ven_s, W_VEN)

                is_sel = (selected_ip == hr.ip)
                base_attr = curses.A_REVERSE if is_sel else 0

                _safe_addnstr(stdscr, y, X_IP, ip_col, (curses.color_pair(1) | base_attr))
                _safe_addnstr(stdscr, y, X_RTT, rtt_col, (curses.color_pair(6) | base_attr))
                _safe_addnstr(stdscr, y, X_HOST, host_col, (curses.color_pair(5) | base_attr))
                _safe_addnstr(stdscr, y, X_MAC, mac_col, (curses.color_pair(6) | base_attr))
                _safe_addnstr(stdscr, y, X_VEN, ven_col, (curses.color_pair(5) | base_attr))
                _safe_addnstr(stdscr, y, X_PORTS, ports_s, (curses.color_pair(4) | base_attr))

            # Details pane separator
            detail_top = list_top_y + list_h
            _safe_addnstr(stdscr, detail_top, 0, ("─" * (w - 1)) if w > 1 else "", curses.color_pair(3))
            detail_top += 1
            
 
            sel: Optional[HostResult] = None
            if selected_ip:
                for r in rows:
                    if r.ip == selected_ip:
                        sel = r
                        break

            if sel:
                ip_s = sel.ip
                hn = _s(sel.hostname)
                mac = _s(sel.mac)
                ven = _s(sel.vendor)
                rtt = ("%.1fms" % sel.rtt_ms) if sel.rtt_ms is not None else ""
                last_age = int(time.time() - sel.last_seen) if sel.last_seen else -1

                line1 = f"Selected: {ip_s}  RTT: {rtt}  Last seen: {last_age}s ago"
                _safe_addnstr(stdscr, detail_top, 0, line1.ljust(w), curses.color_pair(6) | curses.A_BOLD)
                detail_top += 1

                _safe_addnstr(stdscr, detail_top, 0, f"Hostname: {hn or '-'}".ljust(w), curses.color_pair(5))
                detail_top += 1

                _safe_addnstr(stdscr, detail_top, 0, f"MAC: {mac or '-'}   Vendor: {ven or '-'}".ljust(w), curses.color_pair(5))
                detail_top += 1

                ports_list = sel.open_ports[:]
                if ports_list:
                    _safe_addnstr(stdscr, detail_top, 0, "Open ports:".ljust(w), curses.color_pair(4) | curses.A_BOLD)
                    detail_top += 1

                    parts = []
                    for p in ports_list:
                        icon = icon_for_port.get(p, "•")
                        name = name_for_port.get(p, "tcp")
                        parts.append(f"{icon} {p} ({name})")

                    cur = ""
                    for part in parts:
                        if not cur:
                            cur = part
                        elif len(cur) + 3 + len(part) <= max(1, w - 1):
                            cur += "   " + part
                        else:
                            _safe_addnstr(stdscr, detail_top, 0, cur.ljust(w), curses.color_pair(4))
                            detail_top += 1
                            cur = part
                        if detail_top >= h - 1:
                            break
                    if detail_top < h - 1 and cur:
                        _safe_addnstr(stdscr, detail_top, 0, cur.ljust(w), curses.color_pair(4))
                        detail_top += 1
                else:
                    _safe_addnstr(stdscr, detail_top, 0, "Open ports: (none found)".ljust(w), curses.color_pair(6))
                    detail_top += 1
            else:
                _safe_addnstr(stdscr, detail_top, 0, "Selected: (none)".ljust(w), curses.color_pair(6))
                detail_top += 1

            footer = f"Scan #{st.scan_count} — showing {len(rows)} hosts (TTL {args.ttl}s).  Scroll: {scroll+1}/{max(1,len(rows))}"
            _safe_addnstr(stdscr, h - 1, 0, footer.ljust(w), curses.color_pair(6))
            
            if w >= 110 and h >= 20:
                # Logo (NEW – sits just above footer, bottom-right)
                draw_hat_with_text_highlight(
                    stdscr,
                    LOGO_HAT_SIGNAL,
                    y_offset=1,   # 1 line above footer
                    x_offset=1
                )

            stdscr.refresh()
            time.sleep(0.03)

    finally:
        stop_evt.set()
        trigger_evt.set()
        try:
            worker.join(timeout=1.0)
        except Exception:
            pass


# ----------------------------
# CLI
# ----------------------------
def build_argparser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Curses LAN scanner: ping + port scan + hostname + MAC/vendor",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    p.add_argument("--range", required=True, help="IP range in CIDR (e.g. 192.168.1.0/24)")
    p.add_argument("--interval", type=float, default=10.0, help="Scan interval in seconds")
    p.add_argument(
        "--ports",
        default="default",
        help='Ports to scan: "default" or list like "22,80,443" or ranges "1-1024,3389"',
    )
    p.add_argument("--ping-timeout", type=float, default=1.0, help="Ping timeout (seconds)")
    p.add_argument("--port-timeout", type=float, default=0.35, help="TCP connect timeout per port (seconds)")
    p.add_argument("--workers", type=int, default=128, help="Thread pool size")
    p.add_argument("--ttl", type=int, default=90, help="Keep hosts visible for this many seconds since last seen (0 disables expiry)")
    p.add_argument("--limit", type=int, default=None, help="Limit number of IPs scanned (debug)")

    p.add_argument("--no-dns", action="store_true", help="Disable reverse DNS lookups")

    # Vendor options
    p.add_argument("--no-vendor", action="store_true", help="Disable MAC vendor enrichment entirely")
    p.add_argument(
        "--vendor-api",
        choices=["macvendors", "none"],
        default="macvendors",
        help="Which online vendor API to use (set to 'none' to disable online calls)",
    )
    p.add_argument(
        "--vendor-cache",
        default="~/.cache/lan_scout/mac_vendors.json",
        help="JSON cache file for OUI→vendor lookups",
    )
    p.add_argument("--vendor-timeout", type=float, default=1.2, help="Vendor API HTTP timeout (seconds)")
    p.add_argument("--vendor-rps", type=float, default=1.0, help="Vendor API max requests/second (be nice)")
    p.add_argument("--vendor-flush-interval", type=float, default=10.0, help="How often to flush vendor cache to disk (seconds)")

    # UI options
    p.add_argument("--sort", choices=SORT_MODES, default="recent", help="Initial sort mode (press 's' to cycle)")
    p.add_argument("--detail-height", type=int, default=8, help="Height of the detail pane at the bottom")
    p.add_argument("--page-step", type=int, default=10, help="Rows to jump with PgUp/PgDn")
    p.add_argument("--legend-items", type=int, default=10, help="Max legend items to display")
    return p


def main() -> int:
    args = build_argparser().parse_args()

    try:
        ipaddress.ip_network(args.range, strict=False)
    except Exception as e:
        print(f"Invalid --range: {e}", file=sys.stderr)
        return 2

    if args.interval < 0.5:
        print("--interval must be >= 0.5s", file=sys.stderr)
        return 2

    if args.vendor_api == "none":
        args.vendor_api = ""  # treat as disabled

    import curses

    try:
        curses.wrapper(curses_main, args)
    except KeyboardInterrupt:
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

