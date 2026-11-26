"""Observe incoming packets at both endpoints of an existing IPv4 tunnel."""
import concurrent.futures
from datetime import datetime
from html import escape
from pathlib import Path
import argparse
import ipaddress
import json
import os
import re
import base64
import hashlib
from getpass import getpass
import socket

try:
    import paramiko
except ImportError:
    raise SystemExit("Install SSH support with: python -m pip install paramiko")
import tempfile


def read_ip(prompt):
    return str(ipaddress.IPv4Address(input(prompt).strip()))


class ConfirmServerKey(paramiko.MissingHostKeyPolicy):
    def missing_host_key(self, client, hostname, key):
        digest = hashlib.sha256(key.asbytes()).digest()
        fingerprint = base64.b64encode(digest).decode("ascii").rstrip("=")
        print(f"Server key for {hostname}: SHA256:{fingerprint}")
        if input("Verified against your server fingerprint? [yes/no]: ").strip().lower() != "yes":
            raise ValueError("Server key was not confirmed")


def login(label):
    host = read_ip(f"SSH IPv4 address for {label}: ")
    user = input("SSH username [root]: ").strip() or "root"
    port = int(input("SSH port [22]: ").strip() or "22")
    if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]*", user) or not 1 <= port <= 65535:
        raise ValueError("Invalid SSH username or port")
    client = paramiko.SSHClient()
    known_hosts = Path.home() / ".ssh" / "known_hosts"
    try:
        if known_hosts.is_file():
            client.load_host_keys(str(known_hosts))
        client.set_missing_host_key_policy(ConfirmServerKey())
        password = getpass(f"SSH password for {user}@{host} ({label}): ")
        client.connect(host, port=port, username=user, password=password,
                       allow_agent=False, look_for_keys=False, timeout=12,
                       banner_timeout=15, auth_timeout=15)
    except BaseException:
        client.close()
        raise
    print(f"Connected to {label}.", flush=True)
    return client


def observe(client, white, iface):
    command = (
        'if [ "$(id -u)" != 0 ]; then set -- sudo -n; else set --; fi; '
        f'exec "$@" timeout 30 tcpdump -nn -p -Q in -i {iface} -c 1 '
        f"'ip and src host {white}'"
    )
    code, output = run_remote(client, command)
    if code == 0:
        return "Observed", output
    if code == 124:
        return "Inconclusive", output
    return "Error", output or f"Remote exit code {code}"


def tunnel_ping(client, device, peer):
    code, output = run_remote(client, f"LC_ALL=C ping -4 -n -I {device} -c 3 -W 2 {peer}")
    if code == 0:
        return "Reply", output
    if code == 1:
        return "No reply", output
    return "Error", output or f"Remote exit code {code}"


def http3_probe(client, device, peer, hostname, port):
    # Use the tunnel device and peer IP while preserving TLS server identity.
    command = (
        f"curl -q --http3-only --noproxy '*' --interface {device} "
        f"--resolve {hostname}:{port}:{peer} --max-time 8 -sS -o /dev/null "
        f"-w 'HTTP/%{{http_version}} %{{http_code}}' https://{hostname}:{port}/"
    )
    code, output = run_remote(client, command)
    if code == 0 and re.fullmatch(r"HTTP/3(?:\.0)? [1-5]\d{2}", output):
        return "H3 reply", output
    return "H3 unconfirmed", output or f"curl exit code {code}"


def ping_summary(output):
    loss = re.search(r"([0-9.]+)% packet loss", output)
    rtt = re.search(r"= [0-9.]+/([0-9.]+)/[0-9.]+(?:/[0-9.]+)? ms", output)
    parts = []
    if loss:
        parts.append(f"{FA['loss']}: {loss[1]}%")
    if rtt:
        parts.append(f"{FA['rtt']}: {rtt[1]} {FA['ms']}")
    return " | ".join(parts)


def run_remote(client, command):
    with client.get_transport().open_session(timeout=15) as channel:
        channel.settimeout(45)
        channel.set_combine_stderr(True)
        channel.exec_command(command)
        with channel.makefile("rb") as stream:
            output = stream.read().decode("utf-8", errors="replace").strip()
        code = channel.recv_exit_status()
    return code, output


# Escaped Persian strings keep the Python source readable in LTR editors.
FA = {
    "details": '\u062c\u0632\u0626\u06cc\u0627\u062a \u0622\u0632\u0645\u0648\u0646',
    "Discovery": '\u0622\u062f\u0631\u0633 \u062f\u0648 \u0633\u0631 \u062a\u0648\u0646\u0644 \u0628\u0647\u200c\u0637\u0648\u0631 \u06cc\u06a9\u062a\u0627 \u0634\u0646\u0627\u0633\u0627\u06cc\u06cc \u0646\u0634\u062f\u061b \u067e\u06cc\u0646\u06af \u0627\u062c\u0631\u0627 \u0646\u0634\u062f.',
    'ms': '\u0645\u06cc\u0644\u06cc\u200c\u062b\u0627\u0646\u06cc\u0647',
    'rtt': '\u0645\u06cc\u0627\u0646\u06af\u06cc\u0646 \u0632\u0645\u0627\u0646 \u0631\u0641\u062a\u200c\u0648\u0628\u0631\u06af\u0634\u062a',
    'loss': '\u0628\u0633\u062a\u0647\u200c\u0647\u0627\u06cc \u0627\u0632\u062f\u0633\u062a\u200c\u0631\u0641\u062a\u0647',
    'h3': '\u0622\u0632\u0645\u0648\u0646 \u0633\u0631\u0648\u06cc\u0633 HTTP/3 \u062f\u0627\u062e\u0644 \u062a\u0648\u0646\u0644',
    'H3 unconfirmed': '\u0627\u0631\u062a\u0628\u0627\u0637 HTTP/3 \u062a\u0623\u06cc\u06cc\u062f \u0646\u0634\u062f',
    'H3 reply': '\u067e\u0627\u0633\u062e HTTP/3 \u062f\u0631\u06cc\u0627\u0641\u062a \u0634\u062f',
    'Reply': '\u067e\u0627\u0633\u062e \u067e\u06cc\u0646\u06af \u0627\u0632 \u0622\u062f\u0631\u0633 \u062f\u0627\u062e\u0644\u06cc \u0637\u0631\u0641 \u0645\u0642\u0627\u0628\u0644 \u062f\u0631\u06cc\u0627\u0641\u062a \u0634\u062f',
    'No reply': '\u067e\u06cc\u0646\u06af \u067e\u0627\u0633\u062e\u06cc \u0646\u06af\u0631\u0641\u062a\u061b \u0648\u0636\u0639\u06cc\u062a \u062a\u0648\u0646\u0644 \u0646\u0627\u0645\u0634\u062e\u0635 \u0627\u0633\u062a',
    'Skipped': '\u0627\u062c\u0631\u0627 \u0646\u0634\u062f',
    'ping': '\u067e\u06cc\u0646\u06af \u0627\u0632 \u0627\u06cc\u0646 \u0633\u0631\u0648\u0631 \u0628\u0647 \u0622\u062f\u0631\u0633 \u062f\u0627\u062e\u0644\u06cc \u0637\u0631\u0641 \u0645\u0642\u0627\u0628\u0644',
    'capture': '\u0645\u0634\u0627\u0647\u062f\u0647\u0654 \u0622\u06cc\u200c\u067e\u06cc \u0648\u0627\u06cc\u062a \u062f\u0631 \u0648\u0631\u0648\u062f\u06cc \u0627\u06cc\u0646 \u0633\u0631\u0648\u0631',
    'server': '\u0633\u0631\u0648\u0631',
    'Iran': '\u0627\u06cc\u0631\u0627\u0646',
    'Abroad': '\u062e\u0627\u0631\u062c',
    'Observed': '\u0628\u0633\u062a\u0647\u200c\u0627\u06cc \u0628\u0627 \u0645\u0628\u062f\u0623 \u0648\u0627\u0631\u062f\u0634\u062f\u0647 \u062f\u0631\u06cc\u0627\u0641\u062a \u0634\u062f',
    'Inconclusive': '\u062f\u0631 \u06f3\u06f0 \u062b\u0627\u0646\u06cc\u0647 \u0628\u0633\u062a\u0647\u200c\u0627\u06cc \u062f\u06cc\u062f\u0647 \u0646\u0634\u062f\u061b \u0646\u062a\u06cc\u062c\u0647 \u0646\u0627\u0645\u0634\u062e\u0635 \u0627\u0633\u062a',
    'Error': '\u062e\u0637\u0627\u06cc \u067e\u0627\u06cc\u0634',
    'Setup error': '\u062e\u0637\u0627 \u062f\u0631 \u0622\u0645\u0627\u062f\u0647\u200c\u0633\u0627\u0632\u06cc \u0627\u062a\u0635\u0627\u0644 \u06cc\u0627 \u0631\u0627\u0628\u0637 \u0634\u0628\u06a9\u0647',
    'SSH timeout': '\u0645\u0647\u0644\u062a \u067e\u0627\u0633\u062e \u0627\u062a\u0635\u0627\u0644 \u062a\u0645\u0627\u0645 \u0634\u062f',
    'title': '\u06af\u0632\u0627\u0631\u0634 \u067e\u0627\u06cc\u0634 \u062a\u0648\u0646\u0644',
    'source': '\u0622\u06cc\u200c\u067e\u06cc \u0645\u0628\u062f\u0623 \u0645\u0648\u0631\u062f \u0627\u0646\u062a\u0638\u0627\u0631',
    'time': '\u0632\u0645\u0627\u0646 \u067e\u0627\u06cc\u0627\u0646 \u067e\u0627\u06cc\u0634',
    'receiver': '\u0633\u0631\u0648\u0631 \u06af\u06cc\u0631\u0646\u062f\u0647',
    'result': '\u0646\u062a\u06cc\u062c\u0647',
    'note': '\u0645\u0634\u0627\u0647\u062f\u0647\u0654 \u0628\u0633\u062a\u0647 \u0641\u0642\u0637 \u0622\u062f\u0631\u0633 \u0645\u0628\u062f\u0623 \u062b\u0628\u062a\u200c\u0634\u062f\u0647 \u062f\u0631 \u0622\u0646 \u0631\u0627 \u0646\u0634\u0627\u0646 \u0645\u06cc\u200c\u062f\u0647\u062f. \u0628\u0631\u0627\u06cc \u062a\u0634\u062e\u06cc\u0635 \u0641\u0631\u0633\u062a\u0646\u062f\u0647\u0654 \u0648\u0627\u0642\u0639\u06cc \u06cc\u0627 \u0639\u0644\u062a \u0646\u0631\u0633\u06cc\u062f\u0646 \u0628\u0633\u062a\u0647\u060c \u0634\u0648\u0627\u0647\u062f \u0628\u06cc\u0634\u062a\u0631\u06cc \u0644\u0627\u0632\u0645 \u0627\u0633\u062a.',
}


def write_report(white, results, pings, h3):
    rows = []
    for label in ("Iran", "Abroad"):
        cells = []
        for status, detail in (results[label], pings[label], h3[label]):
            diagnostic = f'<details><summary>{FA["details"]}</summary><pre dir="ltr">{escape(detail)}</pre></details>' if detail else ""
            if status in ("Reply", "No reply"):
                diagnostic = escape(ping_summary(detail)) + diagnostic
            cells.append(f"<td>{FA[status]}{diagnostic}</td>")
        rows.append(f"<tr><th>{FA[label]}</th>{''.join(cells)}</tr>")
    now = datetime.now().astimezone().isoformat(timespec="seconds")
    page = f"""<!doctype html>
<html lang="fa" dir="rtl"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{FA['title']}</title>
<style>
body {{font: 1rem/1.8 Tahoma,sans-serif;color:#172e38;max-width:72rem;margin:3rem auto;padding:0 1rem}}
table {{width:100%;border-collapse:collapse}} th,td {{text-align:start;padding:.7rem;border-bottom:1px solid #cdd}}
thead {{background:#eaf2f1}} pre {{white-space:pre-wrap;overflow-wrap:anywhere;text-align:left}}
</style>
<h1>{FA['title']}</h1><p>{FA['source']}: <bdi>{escape(white)}</bdi><br>
{FA['time']}: <bdi>{now}</bdi></p>
<table><thead><tr><th>{FA['server']}</th><th>{FA['capture']}</th><th>{FA['ping']}</th><th>{FA['h3']}</th></tr></thead>
<tbody>{''.join(rows)}</tbody></table><p>{FA['note']}</p></html>"""
    target = Path(__file__).resolve().with_name("tunnel_report.html")
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=target.parent,
                                     delete=False) as stream:
        stream.write(page)
    os.replace(stream.name, target)
    return target


def tunnel_addresses(client):
    code, output = run_remote(client, "ip -j -d -4 address show up")
    if code:
        raise ValueError(output or "Could not read interface inventory")
    addresses = []
    kinds = {"tun", "wireguard", "gre", "gretap", "ipip", "vti", "vxlan", "geneve"}
    for link in json.loads(output):
        name = link.get("ifname", "")
        if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.:-]*", name):
            continue
        if link.get("linkinfo", {}).get("info_kind") not in kinds:
            continue
        for addr in link.get("addr_info", []):
            if addr.get("family") != "inet":
                continue
            local = ipaddress.IPv4Address(addr["local"])
            remote = addr.get("peer")
            network = ipaddress.IPv4Network((local, addr["prefixlen"]), strict=False)
            peer = ipaddress.IPv4Interface(remote).ip if remote else None
            addresses.append((name, local, network, peer))
    return addresses


def find_pairs(left, right):
    pairs = set()
    for dev, local, subnet, peer in left:
        for other, remote, other_subnet, other_peer in right:
            if local == remote:
                continue
            if (peer == remote if peer else remote in subnet) and (
                    other_peer == local if other_peer else local in other_subnet):
                pairs.add(((dev, str(remote)), (other, str(local))))
    return sorted(pairs)


def auto_targets(endpoints, pings):
    if len(endpoints) != 2:
        reason = "Both SSH sessions are required for automatic discovery."
    else:
        try:
            pairs = find_pairs(tunnel_addresses(endpoints["Iran"]),
                               tunnel_addresses(endpoints["Abroad"]))
            if len(pairs) == 1:
                print(f"Tunnel ping targets: {pairs[0]}")
                return dict(zip(("Iran", "Abroad"), pairs[0]))
            reason = f"Matching IPv4 tunnel pairs: {len(pairs)}. Use --manual to specify endpoints."
        except (ValueError, KeyError, OSError, EOFError, paramiko.SSHException) as error:
            reason = f"Interface discovery failed: {error}"
    print(reason)
    for label in pings:
        pings[label] = ("Discovery", reason)
    return {}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manual", action="store_true", help="Specify interfaces, ping peers and optional HTTP/3 service")
    args = parser.parse_args()
    white = read_ip("Expected source IPv4 address (white IP): ")
    endpoints = {}
    interfaces = {}
    results = {}
    targets = {}
    services = {}
    pings = {label: ("Skipped", "") for label in ("Iran", "Abroad")}
    h3 = pings.copy()
    try:
        for label in ("Iran", "Abroad"):
            try:
                endpoints[label] = login(label)
                if not args.manual:
                    interfaces[label] = "any"
                    continue
                iface = input("Capture interface [default: any]: ").strip()
                if iface and not re.fullmatch(r"[a-zA-Z0-9_.:-]+", iface):
                    raise ValueError("Invalid interface name")
                interfaces[label] = iface or "any"
                dev = input(f"Local tunnel device on {label} for ping [Enter to skip]: ").strip()
                if dev:
                    if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.:-]*", dev):
                        raise ValueError("Invalid tunnel device name")
                    peer = read_ip("Opposite endpoint IPv4 address INSIDE the tunnel: ")
                    targets[label] = (dev, peer)
                    name = input("HTTP/3 service DNS name on that peer [Enter to skip]: ").strip()
                    if name:
                        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}", name):
                            raise ValueError("Invalid service hostname")
                        port = int(input("HTTP/3 service port [443]: ").strip() or "443")
                        if not 1 <= port <= 65535:
                            raise ValueError("Invalid service port")
                        services[label] = (dev, peer, name, port)
            except (ValueError, EOFError, OSError, paramiko.SSHException) as error:
                if label in targets:
                    h3[label] = ("Setup error", str(error))
                elif label in interfaces:
                    pings[label] = ("Setup error", str(error))
                else:
                    results[label] = ("Setup error", str(error))
                print(f"{label}: setup failed ({error})")
        if not args.manual:
            targets = auto_targets(endpoints, pings)
        if interfaces:
            print("Starting capture on: " + ", ".join(interfaces), flush=True)
            with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
                jobs = {pool.submit(observe, endpoints[label], white, iface): (results, label)
                        for label, iface in interfaces.items()}
                for label, (dev, peer) in targets.items():
                    job = pool.submit(tunnel_ping, endpoints[label], dev, peer)
                    jobs[job] = (pings, label)
                for label, service in services.items():
                    job = pool.submit(http3_probe, endpoints[label], *service)
                    jobs[job] = (h3, label)
                for job in concurrent.futures.as_completed(jobs):
                    destination, label = jobs[job]
                    try:
                        destination[label] = job.result()
                    except socket.timeout:
                        destination[label] = ("SSH timeout", "")
                    except (EOFError, OSError, paramiko.SSHException) as error:
                        destination[label] = ("Error", str(error))
        else:
            print("No endpoint ready. Capture skipped.")
    finally:
        for client in endpoints.values():
            client.close()

    report = write_report(white, results, pings, h3)
    print(f"Report saved: {report}")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError) as error:
        raise SystemExit(str(error))
