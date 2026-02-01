# LAN-Scout

A curses-based local area network scanner that combines ping host discovery, TCP connect port scanning, reverse-DNS, and MAC vendor enrichment (local cache + optional online API). It runs in a terminal with an interactive ncurses UI showing live scan results, open ports, hostnames, MAC addresses and vendor names.

I examined `lan_scout.py` to produce this README and included usage examples, CLI options and troubleshooting tips below.

## Features

- Interactive curses UI with:
  - Live scan status and legend
  - Sort modes and selectable rows
  - Details pane showing open ports, hostname, MAC and vendor
  - Mouse support (wheel scroll, click-to-select)
- Background scanning thread so the UI stays responsive
- Host discovery by invoking system `ping` for RTT
- TCP connect scanning for open ports (per-port connect)
- Reverse DNS lookups (optional)
- MAC lookups via local ARP (/proc/net/arp on Linux) plus optional online vendor API (macvendors)
- Local JSON cache for vendor (OUI→vendor) lookups
- Configurable timeouts, worker pool size, scan interval, and more

## Quick start

1. Make sure you have Python 3 installed.
2. Clone the repository or copy `lan_scout.py` to your machine.
3. Run (example):
```bash
python3 lan_scout.py --range 192.168.1.0/24
```

Notes:
- The program requires a terminal that supports curses (a standard Linux/Unix terminal).
- The script calls the system `ping` binary and reads ARP entries (see Compatibility below).
- To quit the UI press `q` (or Ctrl-C).

## Basic usage examples

- Scan a local /24 network (default ports):
```bash
python3 lan_scout.py --range 192.168.1.0/24
```

- Scan with a custom port list:
```bash
python3 lan_scout.py --range 192.168.0.0/24 --ports "22,80,443"
```

- Scan a small subset for testing:
```bash
python3 lan_scout.py --range 192.168.1.0/28 --limit 16 --interval 30
```

- Disable online vendor lookups:
```bash
python3 lan_scout.py --range 192.168.1.0/24 --vendor-api none
```

- Disable DNS and vendor enrichment entirely:
```bash
python3 lan_scout.py --range 192.168.1.0/24 --no-dns --no-vendor
```

## Interactive controls (UI)

- q : quit
- r : rescan immediately
- s : cycle sort mode
- ↑ / ↓ : move selection
- PgUp / PgDn : jump by page-step
- Home / End : jump to top/bottom
- Mouse wheel : scroll (1 line per notch)
- Mouse click : select row
- Middle mouse click : clear selection

Columns shown:
- IP — host IP address
- RTT — ping round-trip time in ms
- HOSTNAME — reverse-DNS (if enabled)
- MAC — MAC address from the ARP table (if available)
- VENDOR — vendor name (from cache or online lookup)
- OPEN PORTS — list of open ports with small icons/labels

There is also a details pane showing per-host open ports with more detail.

## CLI options

The program exposes many command-line options. Important ones:

- --range (required)
  - IP range in CIDR (e.g. `192.168.1.0/24`)
- --interval (float, default: 10.0)
  - Scan interval in seconds (minimum enforced: 0.5s)
- --ports (default: "default")
  - Ports to scan. Accepts:
    - `"default"` (script default list)
    - Comma-separated list: `"22,80,443"`
    - Ranges: `"1-1024,3389"`
- --ping-timeout (float, default: 1.0)
  - Ping timeout in seconds
- --port-timeout (float, default: 0.35)
  - TCP connect timeout per port
- --workers (int, default: 128)
  - Thread pool size used during scans
- --ttl (int, default: 90)
  - Keep hosts visible for this many seconds since last seen (0 disables expiry)
- --limit (int, default: None)
  - Limit number of IPs scanned (useful for debugging)
- --no-dns
  - Disable reverse DNS lookups
- --no-vendor
  - Disable MAC vendor enrichment entirely
- --vendor-api (choices: `macvendors`, `none`, default: `macvendors`)
  - Which online vendor API to use. Use `none` to disable online calls.
- --vendor-cache (default: `~/.cache/lan_scout/mac_vendors.json`)
  - JSON cache file for OUI → vendor lookups
- --vendor-timeout (float, default: 1.2)
  - HTTP timeout for vendor API calls
- --vendor-rps (float, default: 1.0)
  - Max vendor requests per second (rate-limiting)
- --vendor-flush-interval (float, default: 10.0)
  - How often to write the vendor cache to disk (seconds)
- --sort (choices: `recent`, `ip`, `hostname`, `ports`, default: `recent`)
  - Initial sort mode (press `s` to cycle)
- --detail-height (int, default: 8)
  - Height of the detail pane at the bottom
- --page-step (int, default: 10)
  - Rows jumped when pressing PgUp / PgDn
- --legend-items (int, default: 10)
  - Max legend items to display in the legend bar

(These defaults are taken from the script's argument parser.)

## How scanning works (high-level)

1. Ping all IPs in the configured range (threaded):
   - The script looks up the `ping` binary (via `shutil.which`) and runs it once per IP (`ping -c 1 -W <timeout> -n <ip>`).
   - If `ping` is absent or returns non-zero, the host is considered unreachable for discovery purposes.
2. For discovered (alive) hosts, run TCP connect checks concurrently over configured ports.
   - A successful TCP connect marks a port as open.
3. Optionally run reverse DNS lookups in a thread pool to populate hostnames.
4. Read the OS ARP table (Linux: `/proc/net/arp`) to find MAC addresses for discovered hosts.
   - The script calls `ip neigh show` to nudge the kernel neighbor table to populate ARP entries before reading them (if `ip` is present).
5. Vendor enrichment:
   - If a host has a MAC address, the script extracts the OUI and looks up vendor names from the local JSON cache.
   - If missing and online vendor lookup is enabled, it will query the configured vendor API (default: `macvendors`) with simple rate limiting, and cache responses locally.

All scanning runs in a background thread; the UI periodically snapshots shared state and renders results.

## Vendor cache

- Default cache path: `~/.cache/lan_scout/mac_vendors.json`
- Format: JSON mapping OUI (lowercase hex, e.g. `aabbcc`) to vendor name:
```json
{
  "aabbcc": "Vendor Name",
  "112233": "Another Vendor"
}
```
- The cache is updated and periodically flushed to disk by the background worker. You can change the path with `--vendor-cache`.

## Compatibility and limitations

- The script uses the system `ping` binary. Behavior depends on the local `ping` implementation and available flags. The implementation used in the script invokes:
  - `ping -c 1 -W <seconds> -n <ip>`
  - On some platforms (notably macOS/BSD), command-line options and semantics differ; ping-based discovery may not work or may need adaptation.
- MAC address reading currently expects Linux-style ARP (reads `/proc/net/arp`). Without `/proc/net/arp`, MAC detection will be limited or absent.
- The script calls `ip neigh show` (if the `ip` utility is available) to refresh the neighbor table. If `ip` is not present, ARP refresh is skipped.
- No raw sockets are used; scanning relies on subprocess `ping` and TCP connect via Python sockets. This generally means you do not need root privileges, but system `ping` may require privileges depending on how it is installed (on many Linux systems `ping` is setuid).
- Scanning large ranges and/or many ports is resource-intensive. Tune `--workers`, `--interval`, and timeouts to suit your environment. Use `--limit` for testing.

## Troubleshooting

- No hosts discovered?
  - Ensure `python3` and the `ping` binary are available in PATH.
  - Verify `ping -c 1 <ip>` works from your shell.
  - If you are on a non-Linux OS, ARP-based MAC discovery may not work; vendor names may be missing.
- MAC/vendor names missing:
  - If MAC is present but vendor is empty, the OUI might not be in the cache and the vendor API calls may have been disabled (`--no-vendor` or `--vendor-api none`) or failed due to network/timeouts.
  - Check the vendor cache file; you can pre-populate it if needed.
- UI rendering problems:
  - Ensure the terminal supports curses (use a standard terminal emulator).
  - Small terminals may truncate columns; resize to at least ~110×20 for the full logo and layout.
- Performance tuning:
  - Increase `--workers` for higher concurrency (careful—high values may overwhelm your network or target hosts).
  - Increase `--port-timeout` to be more tolerant, or decrease to speed up scanning with more false negatives.
  - Increase `--interval` to reduce scan frequency.

## Safety and responsible use

- Only run LAN-Scout on networks and devices you own or are authorized to scan.
- Port scanning and network probing can be disruptive or trigger intrusion detection systems. Use with care and follow organizational policies.

## Development / Contributing

- `lan_scout.py` is a single-file script; contributions (issues, PRs) are welcome.
- For platform-specific fixes (e.g., macOS ping flags, ARP collection on non-Linux systems), please open an issue or submit a PR with tests/notes.

## Example command summary

- Default quick scan:
```bash
python3 lan_scout.py --range 192.168.1.0/24
```
- Full scan with many ports (use with care):
```bash
python3 lan_scout.py --range 10.0.0.0/16 --ports "1-1024,8080,8443" --workers 256 --interval 60
```

---

If you want, I can:
- Replace the repository README with this file via a pull request, or
- Add short platform-specific notes (macOS/BSD) and suggested patches to make ping/ARP discovery more portable.

```
