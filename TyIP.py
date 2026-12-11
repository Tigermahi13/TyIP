#!/usr/bin/env python3

import os
import re
import sys
import ssl
import time
import json
import socket
import struct
import ipaddress
import subprocess
import urllib.request
import hashlib
import platform
from datetime import datetime

SECRET_SALT = "TyIP_Secret_2026_ChangeMe"

def get_device_id() -> str:
    info = f"{platform.system()}-{platform.machine()}-{os.path.expanduser('~')}"
    return hashlib.sha256(info.encode("utf-8")).hexdigest()[:10].upper()

def expected_key(device_id: str) -> str:
    raw = f"{device_id.strip()}:{SECRET_SALT}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:12].upper()

def verify_access():
    dev_id = get_device_id()
    print(f"\n[*] Your Device ID: {dev_id}")
    user_key = input("[?] Enter Access Key: ").strip().upper()
    if user_key != expected_key(dev_id):
        print("[!] Invalid Access Key. Contact the author to unlock.")
        sys.exit(1)
    print("[+] Access Granted!\n")

verify_access()

RED_BOLD = "\x1b[1;38;2;255;50;50m"
GREEN_BOLD = "\x1b[1;38;2;0;255;100m"
CYAN_BOLD = "\x1b[1;38;2;0;255;255m"
YELLOW_BOLD = "\x1b[1;38;2;255;255;0m"
RESET = "\x1b[0m"

REPORT_DIR = "pentest_reports"
TOR_HOST = "127.0.0.1"
TOR_SOCKS_PORT = 9050
TOR_CTRL_PORT = 9051

_MANAGED_TOR_PROC = None


def is_port_open(host, port, timeout=1.0):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def ensure_tor_running(startup_timeout=60):

    global _MANAGED_TOR_PROC

    if is_port_open(TOR_HOST, TOR_SOCKS_PORT, timeout=1.0):
        print(GREEN_BOLD + f"[+] Tor already running on {TOR_HOST}:{TOR_SOCKS_PORT}." + RESET)
        return True

    print(YELLOW_BOLD + f"[*] Starting Tor service ({TOR_HOST}:{TOR_SOCKS_PORT})..." + RESET)
    try:
        _MANAGED_TOR_PROC = subprocess.Popen(
            ["tor"],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
        )
    except FileNotFoundError:
        print(RED_BOLD + "[-] 'tor' command not found! Install it first (e.g. pkg install tor)." + RESET)
        return False
    except Exception as e:
        print(RED_BOLD + f"[-] Failed to start Tor: {e}" + RESET)
        return False

    start_ts = time.time()
    if _MANAGED_TOR_PROC.stdout:
        for line in _MANAGED_TOR_PROC.stdout:
            if "Bootstrapped 100%" in line or is_port_open(TOR_HOST, TOR_SOCKS_PORT, timeout=0.5):
                print(GREEN_BOLD + "[+] Tor is ready!" + RESET)
                return True
            if time.time() - start_ts > startup_timeout:
                break

    while time.time() - start_ts <= startup_timeout:
        if is_port_open(TOR_HOST, TOR_SOCKS_PORT, timeout=1.0):
            print(GREEN_BOLD + "[+] Tor SOCKS5 port is open and ready!" + RESET)
            return True
        if _MANAGED_TOR_PROC.poll() is not None:
            print(RED_BOLD + "[-] Tor process exited unexpectedly." + RESET)
            return False
        time.sleep(1)

    print(YELLOW_BOLD + "[!] Tor startup took longer than expected; continuing anyway..." + RESET)
    return is_port_open(TOR_HOST, TOR_SOCKS_PORT, timeout=1.0)


def stop_managed_tor():

    global _MANAGED_TOR_PROC
    if _MANAGED_TOR_PROC is not None and _MANAGED_TOR_PROC.poll() is None:
        print(YELLOW_BOLD + "\n[*] Stopping managed Tor process..." + RESET)
        _MANAGED_TOR_PROC.terminate()
        try:
            _MANAGED_TOR_PROC.wait(timeout=5)
        except subprocess.TimeoutExpired:
            _MANAGED_TOR_PROC.kill()
        _MANAGED_TOR_PROC = None


def ensure_report_dir():
    if not os.path.exists(REPORT_DIR):
        os.makedirs(REPORT_DIR)


def save_report(module_name, target, txt_lines, findings):
    ensure_report_dir()
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_t = "".join(c if c.isalnum() or c in ("-", "_") else "_" for c in target)
    base = os.path.join(REPORT_DIR, f"{module_name}_{safe_t}_{ts}")
    txt_path = base + ".txt"
    json_path = base + ".json"

    with open(txt_path, "w", encoding="utf-8") as f:
        f.write("=== TYIPSUITE v2.0 REPORT ===\n")
        f.write(f"Module    : {module_name}\n")
        f.write(f"Target    : {target}\n")
        f.write(f"Timestamp : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write("=" * 30 + "\n\n")
        for line in txt_lines:
            f.write(line + "\n")

    with open(json_path, "w", encoding="utf-8") as jf:
        json.dump({
            "suite": "TyIPSuite v2.0",
            "module": module_name,
            "target": target,
            "timestamp": datetime.now().isoformat(),
            "findings": findings
        }, jf, indent=2, ensure_ascii=False)

    return txt_path, json_path


def banner():
    os.system("clear" if os.name != "nt" else "cls")
    art = f"""{GREEN_BOLD}+====================================================================+
|                                                                    |
|  ██████████████    ██████  ████████                                |
|        ██            ██    ██      ██                              |
|        ██            ██    ██      ██                              |
|        ██  ██  ██    ██    ██      ██                              |
|        ██  ██  ██    ██    ████████                                |
|        ██  ██  ██    ██    ██                                      |
|        ██  ██████    ██    ██                                      |
|        ██      ██    ██    ██                                      |
|        ██      ██  ██████  ██                                      |
|                ██                                                  |
|               ███                                                  |
|                                                                    |
|                                                                    |
|                                                                    |
|                 Made by mahisec_13                                 |
|                                                                    |
|            Team Bangladesh × Phantom Team                          |
|                                                                    |
|       [ TyIP- IP ROTATOR & METADATA RECON ]                        |
|  Auto Tor Rotation | SOCKS5 Check | Metadata IP Parser             |
|           Authorized Lab & Learning Use Only                       |
+====================================================================+{RESET}"""
    print(art)


def _socks5_connect(dest_host, dest_port, proxy_host=TOR_HOST, proxy_port=TOR_SOCKS_PORT, timeout=8):
    s = socket.create_connection((proxy_host, proxy_port), timeout=timeout)
    s.settimeout(timeout)
    # NO AUTH (0x00)
    s.sendall(b"\x05\x01\x00")
    resp = s.recv(2)
    if len(resp) < 2 or resp[0] != 0x05 or resp[1] != 0x00:
        s.close()
        raise RuntimeError("SOCKS5 handshake failed")

    # CONNECT via domain name (ATYP = 0x03)
    host_bytes = dest_host.encode("utf-8")
    req = b"\x05\x01\x00\x03" + bytes([len(host_bytes)]) + host_bytes + struct.pack("!H", dest_port)
    s.sendall(req)
    hdr = s.recv(4)
    if len(hdr) < 4 or hdr[1] != 0x00:
        s.close()
        raise RuntimeError(f"SOCKS5 connect error code: {hdr[1] if len(hdr) > 1 else 'unknown'}")

    atyp = hdr[3]
    if atyp == 0x01:
        s.recv(4 + 2)
    elif atyp == 0x04:
        s.recv(16 + 2)
    elif atyp == 0x03:
        ln = s.recv(1)[0]
        s.recv(ln + 2)
    return s


def fetch_via_socks5_json(url, timeout=8):
    parsed = urllib.request.urlparse(url)
    host = parsed.hostname
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query

    raw_sock = _socks5_connect(host, port, timeout=timeout)
    if parsed.scheme == "https":
        ctx = ssl.create_default_context()
        sock = ctx.wrap_socket(raw_sock, server_hostname=host)
    else:
        sock = raw_sock

    http_req = (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        f"User-Agent: Mozilla/5.0\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("utf-8")
    sock.sendall(http_req)

    chunks = []
    while True:
        data = sock.recv(4096)
        if not data:
            break
        chunks.append(data)
    sock.close()

    raw_resp = b"".join(chunks).decode("utf-8", errors="replace")
    body = raw_resp.split("\r\n\r\n", 1)[1] if "\r\n\r\n" in raw_resp else raw_resp
    # Handle chunked encoding if present
    if "Transfer-Encoding: chunked" in raw_resp:
        decoded = []
        pos = 0
        while pos < len(body):
            line_end = body.find("\r\n", pos)
            if line_end == -1:
                break
            hex_len = body[pos:line_end].split(";", 1)[0].strip()
            try:
                chunk_len = int(hex_len, 16)
            except ValueError:
                break
            if chunk_len == 0:
                break
            start = line_end + 2
            decoded.append(body[start:start + chunk_len])
            pos = start + chunk_len + 2
        body = "".join(decoded)

    return json.loads(body)


def fetch_public_ip(use_tor_socks=False):
    url = "https://api.ipify.org?format=json"
    try:
        if use_tor_socks:
            data = fetch_via_socks5_json(url, timeout=10)
            return data.get("ip")
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=7) as r:
            data = json.loads(r.read().decode("utf-8"))
            return data.get("ip")
    except Exception:
        return None


def lookup_geo_asn(ip, use_tor_socks=False):
    url = f"http://ip-api.com/json/{ip}?fields=status,country,regionName,city,isp,org,as,query"
    try:
        if use_tor_socks:
            return fetch_via_socks5_json(url, timeout=10)
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=7) as r:
            return json.loads(r.read().decode("utf-8"))
    except Exception as e:
        return {"status": "fail", "message": str(e)}


def signal_tor_newnym(ctrl_host=TOR_HOST, ctrl_port=TOR_CTRL_PORT, password=""):
    try:
        with socket.create_connection((ctrl_host, ctrl_port), timeout=4) as s:
            if password:
                s.sendall(f'AUTHENTICATE "{password}"\r\n'.encode())
            else:
                s.sendall(b"AUTHENTICATE\r\n")
            auth_resp = s.recv(128).decode("utf-8", errors="ignore")
            if "250" not in auth_resp:
                return False, f"Auth failed: {auth_resp.strip()}"

            s.sendall(b"SIGNAL NEWNYM\r\n")
            sig_resp = s.recv(128).decode("utf-8", errors="ignore")
            if "250" in sig_resp:
                return True, "NEWNYM sent"
            return False, f"Signal failed: {sig_resp.strip()}"
    except Exception as e:
        return False, f"Control port {ctrl_port} unreachable ({e})"


def auto_ip_rotator():
    print(YELLOW_BOLD + "\n[+] 1. Auto IP Rotator (Tor Control + SOCKS5 Verify)" + RESET)
    try:
        interval = int(input(CYAN_BOLD + "Rotation interval in seconds (min 5, e.g., 15): " + RESET).strip())
        cycles = int(input(CYAN_BOLD + "Cycles to run (0 for continuous until Ctrl+C): " + RESET).strip())
        use_socks = input(CYAN_BOLD + "Check IP through Tor SOCKS5 (127.0.0.1:9050)? (y/n) [y]: " + RESET).strip().lower() != "n"
        ctrl_pass = input(CYAN_BOLD + "Tor control password (blank if none): " + RESET).strip()
    except ValueError:
        print(RED_BOLD + "[-] Invalid numeric input!" + RESET)
        input(YELLOW_BOLD + "\nPress Enter to return..." + RESET)
        return

    interval = max(5, interval)
    txt_lines = []
    history = []
    seen_ips = []
    step = 0

    print(CYAN_BOLD + f"\n[*] Starting rotation every {interval}s. Press Ctrl+C to stop.\n" + RESET)
    try:
        while cycles == 0 or step < cycles:
            step += 1
            ok, msg = signal_tor_newnym(password=ctrl_pass)
            time.sleep(2)
            cur_ip = fetch_public_ip(use_tor_socks=use_socks)
            stamp = datetime.now().strftime("%H:%M:%S")
            is_new = bool(cur_ip and cur_ip not in seen_ips)
            if cur_ip:
                seen_ips.append(cur_ip)

            geo = lookup_geo_asn(cur_ip, use_tor_socks=use_socks) if cur_ip else {}
            loc = f"{geo.get('city', '?')}, {geo.get('country', '?')}" if geo.get("status") == "success" else "N/A"
            mode_tag = "TOR_SOCKS5" if use_socks else "DIRECT"

            line = f"[{stamp}] #{step} | {msg} | {mode_tag} IP: {cur_ip or 'N/A'} | Loc: {loc} | NewIP: {is_new}"
            color = GREEN_BOLD if (ok and cur_ip) else YELLOW_BOLD
            print(f"{color}{line}{RESET}")
            txt_lines.append(line)
            history.append({
                "step": step,
                "time": stamp,
                "signaled": ok,
                "control_msg": msg,
                "mode": mode_tag,
                "ip": cur_ip,
                "new_ip_observed": is_new,
                "location": loc
            })

            if cycles == 0 or step < cycles:
                time.sleep(interval)
    except KeyboardInterrupt:
        print(RED_BOLD + "\n[!] Rotation stopped by user." + RESET)

    summary_line = f"Total Cycles: {step} | Unique IPs Seen: {len(set(seen_ips))}"
    print(CYAN_BOLD + f"\n[*] {summary_line}" + RESET)
    txt_lines.append("\n" + summary_line)

    txt_path, json_path = save_report("tor_ip_rotation", "tor_session", txt_lines, {"summary": summary_line, "history": history})
    print(CYAN_BOLD + f"[+] TXT : {txt_path}" + RESET)
    print(CYAN_BOLD + f"[+] JSON: {json_path}" + RESET)
    input(YELLOW_BOLD + "\nPress Enter to return..." + RESET)


def check_ip_and_asn():
    print(YELLOW_BOLD + "\n[+] 2. Active IP & ASN/Geo Inspector" + RESET)
    custom_ip = input(CYAN_BOLD + "Enter IP to inspect (blank for current active IP): " + RESET).strip()
    use_socks = False
    if not custom_ip:
        use_socks = input(CYAN_BOLD + "Query via Tor SOCKS5 (127.0.0.1:9050)? (y/n) [y]: " + RESET).strip().lower() != "n"
        ip = fetch_public_ip(use_tor_socks=use_socks)
    else:
        ip = custom_ip

    if not ip:
        print(RED_BOLD + "[-] Could not determine IP address." + RESET)
        input(YELLOW_BOLD + "\nPress Enter to return..." + RESET)
        return

    geo = lookup_geo_asn(ip, use_tor_socks=use_socks)
    info = {
        "ip": ip,
        "via_tor_socks5": use_socks,
        "country": geo.get("country", "N/A"),
        "region": geo.get("regionName", "N/A"),
        "city": geo.get("city", "N/A"),
        "isp": geo.get("isp", "N/A"),
        "org": geo.get("org", "N/A"),
        "asn": geo.get("as", "N/A")
    }

    print(GREEN_BOLD + "\n--- IP Intelligence ---" + RESET)
    txt_lines = []
    for k, v in info.items():
        line = f"{k}: {v}"
        print(f"{CYAN_BOLD}  {line}{RESET}")
        txt_lines.append(line)

    txt_path, json_path = save_report("ip_inspect", ip, txt_lines, info)
    print(CYAN_BOLD + f"\n[+] TXT : {txt_path}" + RESET)
    print(CYAN_BOLD + f"[+] JSON: {json_path}" + RESET)
    input(YELLOW_BOLD + "\nPress Enter to return..." + RESET)


def classify_ip(ip_str):
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        if ip_obj.is_private:
            return "Private/LAN"
        if ip_obj.is_loopback:
            return "Loopback"
        if ip_obj.is_reserved:
            return "Reserved"
        return "Public"
    except ValueError:
        return "Invalid"


def metadata_header_ip_recon():
    print(YELLOW_BOLD + "\n[+] 3. Authorized Metadata / Header / Log IP Recon" + RESET)
    print(CYAN_BOLD + "Analyze your own server logs, lab captures, or authorized email/HTTP headers." + RESET)
    mode = input(GREEN_BOLD + "Input from (f)ile or (p)aste? [f/p]: " + RESET).strip().lower()

    content = ""
    label = "pasted_metadata"
    if mode == "f":
        fpath = input(CYAN_BOLD + "Enter file path: " + RESET).strip()
        if not os.path.isfile(fpath):
            print(RED_BOLD + "[-] File not found!" + RESET)
            input(YELLOW_BOLD + "\nPress Enter to return..." + RESET)
            return
        label = os.path.basename(fpath)
        with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()
    else:
        print(CYAN_BOLD + "Paste metadata/headers/log lines (type END on a new line and press Enter):" + RESET)
        lines = []
        while True:
            ln = input()
            if ln.strip() == "END":
                break
            lines.append(ln)
        content = "\n".join(lines)

    header_hints = []
    for line in content.splitlines():
        if re.search(r"(x-forwarded-for|x-real-ip|client-ip|received:|forwarded)", line, re.IGNORECASE):
            header_hints.append(line.strip()[:140])

    ipv4_re = r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b"
    ipv6_re = r"\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b"

    raw_matches = list(dict.fromkeys(re.findall(ipv4_re, content) + re.findall(ipv6_re, content)))
    parsed_ips = []
    for cand in raw_matches:
        try:
            norm_ip = str(ipaddress.ip_address(cand))
            parsed_ips.append({"ip": norm_ip, "scope": classify_ip(norm_ip)})
        except ValueError:
            continue

    print(GREEN_BOLD + f"\n[+] Extracted {len(parsed_ips)} unique IP address(es):" + RESET)
    txt_lines = ["--- Extracted IPs ---"]
    for item in parsed_ips:
        line = f"[{item['scope']}] {item['ip']}"
        color = GREEN_BOLD if item["scope"] == "Public" else YELLOW_BOLD
        print(f"{color}  {line}{RESET}")
        txt_lines.append(line)

    if header_hints:
        print(CYAN_BOLD + f"\n[*] Relevant Header/Routing Lines ({len(header_hints)}):" + RESET)
        txt_lines.append("\n--- Header/Routing Lines ---")
        for h in header_hints[:25]:
            print(f"  {h}")
            txt_lines.append(h)

    if not parsed_ips:
        print(RED_BOLD + "[-] No IP addresses found in metadata." + RESET)
        txt_lines.append("No IP addresses found.")

    findings = {"extracted_ips": parsed_ips, "routing_header_lines": header_hints}
    txt_path, json_path = save_report("metadata_ip_recon", label, txt_lines, findings)
    print(CYAN_BOLD + f"\n[+] TXT : {txt_path}" + RESET)
    print(CYAN_BOLD + f"[+] JSON: {json_path}" + RESET)
    input(YELLOW_BOLD + "\nPress Enter to return..." + RESET)


def main():
    ensure_tor_running()
    try:
        while True:
            banner()
            print(GREEN_BOLD + "1. Auto IP Rotator (Tor Control + SOCKS5 Verify)" + RESET)
            print(CYAN_BOLD + "2. Active IP & ASN/Geo Inspector" + RESET)
            print(YELLOW_BOLD + "3. Authorized Metadata / Header IP Recon" + RESET)
            print(RED_BOLD + "4. Exit" + RESET)

            choice = input(YELLOW_BOLD + "\nEnter choice (1-4): " + RESET).strip()
            if choice == "1":
                auto_ip_rotator()
            elif choice == "2":
                check_ip_and_asn()
            elif choice == "3":
                metadata_header_ip_recon()
            elif choice == "4":
                print(RED_BOLD + "\nExiting TyIP..." + RESET)
                break
            else:
                print(RED_BOLD + "\n[-] Invalid choice!" + RESET)
                time.sleep(1)
    except KeyboardInterrupt:
        print(RED_BOLD + "\n[!] Interrupted by user." + RESET)
    finally:
        stop_managed_tor()


if __name__ == "__main__":
    main()
