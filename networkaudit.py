import csv
import json
import os
import re
import sys
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, List, Tuple, Any

from netmiko import ConnectHandler, NetmikoTimeoutException, NetmikoAuthenticationException


# =========================
# USER SETTINGS
# =========================
USERNAME = os.getenv("NET_USERNAME", "admin")
PASSWORD = os.getenv("NET_PASSWORD", "password")
SECRET = os.getenv("NET_SECRET", "")  # enable secret if needed

DEVICE_TYPE = "cisco_ios"
MAX_WORKERS = 10

INPUT_FILE = "devices.txt"
OUTPUT_DIR = Path("audit_output")
RAW_DIR = OUTPUT_DIR / "raw"
REPORTS_DIR = OUTPUT_DIR / "reports"

# Corporate baseline examples - adjust to your environment
APPROVED_SYSLOG_SERVERS = {"10.10.10.10", "10.20.20.20"}
APPROVED_NTP_SERVERS = {"10.10.1.1", "10.10.1.2"}
APPROVED_TACACS_SERVERS = {"10.30.30.10", "10.30.30.11"}
FORBIDDEN_USERNAMES = {"tempadmin", "test", "cisco"}
IGNORE_UNUSED_VLANS = {"1", "1002", "1003", "1004", "1005"}

COMMANDS = {
    "version": "show version",
    "running_config": "show running-config",
    "ip_int_brief": "show ip interface brief",
    "int_status": "show interface status",
    "vlan_brief": "show vlan brief",
    "int_trunk": "show interface trunk",
    "mac_table": "show mac address-table",
    "cdp_detail": "show cdp neighbors detail",
}


def load_ips(file_path: str) -> List[str]:
    ips = []
    with open(file_path, "r", encoding="utf-8") as f:
        for line in f:
            value = line.strip()
            if value and not value.startswith("#"):
                ips.append(value)
    return ips


def sanitize_filename(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]", "_", value)


def save_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def extract_hostname(running_config: str, version_output: str, fallback_ip: str) -> str:
    m = re.search(r"^hostname\s+(\S+)", running_config, re.MULTILINE)
    if m:
        return m.group(1)
    m2 = re.search(r"^(\S+)\s+uptime is", version_output, re.MULTILINE)
    if m2:
        return m2.group(1)
    return fallback_ip


def extract_syslog_hosts(running_config: str) -> List[str]:
    return re.findall(r"^logging host\s+(\S+)", running_config, re.MULTILINE)


def extract_ntp_servers(running_config: str) -> List[str]:
    return re.findall(r"^ntp server\s+(\S+)", running_config, re.MULTILINE)


def extract_tacacs_servers(running_config: str) -> List[str]:
    results = set()
    for match in re.findall(r"address ipv4\s+(\S+)", running_config):
        results.add(match)
    for match in re.findall(r"^tacacs-server host\s+(\S+)", running_config, re.MULTILINE):
        results.add(match)
    return sorted(results)


def extract_usernames(running_config: str) -> List[str]:
    return re.findall(r"^username\s+(\S+)", running_config, re.MULTILINE)


def extract_snmp_communities(running_config: str) -> List[str]:
    return re.findall(r"^snmp-server community\s+(\S+)", running_config, re.MULTILINE)


def parse_interfaces_with_description(running_config: str) -> Dict[str, Dict[str, Any]]:
    interfaces: Dict[str, Dict[str, Any]] = {}
    current_int = None

    for line in running_config.splitlines():
        if re.match(r"^interface\s+\S+", line):
            current_int = line.split(maxsplit=1)[1].strip()
            interfaces[current_int] = {
                "description": None,
                "shutdown": False,
                "switchport_mode": None,
                "access_vlan": None,
                "voice_vlan": None,
                "trunk_allowed": None,
            }
            continue

        if current_int is None:
            continue

        stripped = line.strip()

        if stripped.startswith("description "):
            interfaces[current_int]["description"] = stripped.replace("description ", "", 1).strip()
        elif stripped == "shutdown":
            interfaces[current_int]["shutdown"] = True
        elif stripped.startswith("switchport mode "):
            interfaces[current_int]["switchport_mode"] = stripped.replace("switchport mode ", "", 1).strip()
        elif stripped.startswith("switchport access vlan "):
            interfaces[current_int]["access_vlan"] = stripped.replace("switchport access vlan ", "", 1).strip()
        elif stripped.startswith("switchport voice vlan "):
            interfaces[current_int]["voice_vlan"] = stripped.replace("switchport voice vlan ", "", 1).strip()
        elif stripped.startswith("switchport trunk allowed vlan "):
            interfaces[current_int]["trunk_allowed"] = stripped.replace("switchport trunk allowed vlan ", "", 1).strip()

    return interfaces


def parse_vlan_brief(vlan_output: str) -> Dict[str, str]:
    vlans = {}
    for line in vlan_output.splitlines():
        m = re.match(r"^\s*(\d+)\s+(\S+)\s+\S+", line)
        if m:
            vlan_id, vlan_name = m.group(1), m.group(2)
            vlans[vlan_id] = vlan_name
    return vlans


def parse_trunks(trunk_output: str) -> List[Dict[str, str]]:
    trunks = []
    capture = False
    for line in trunk_output.splitlines():
        if line.strip().startswith("Port"):
            capture = True
            continue
        if not capture:
            continue
        if not line.strip():
            continue
        if line.startswith("Port ") or line.startswith("----"):
            continue
        parts = line.split()
        if len(parts) >= 4:
            trunks.append({
                "port": parts[0],
                "mode": parts[1],
                "encapsulation": parts[2],
                "status": parts[3],
            })
    return trunks


def parse_cdp_neighbors(cdp_output: str) -> List[Dict[str, str]]:
    neighbors = []
    blocks = cdp_output.split("-------------------------")
    for block in blocks:
        device_match = re.search(r"Device ID:\s*(.+)", block)
        ip_match = re.search(r"IP address:\s*(\S+)", block)
        local_match = re.search(r"Interface:\s*(.+?),\s*Port ID \(outgoing port\):\s*(.+)", block)

        if device_match or local_match:
            neighbors.append({
                "device_id": device_match.group(1).strip() if device_match else "",
                "ip": ip_match.group(1).strip() if ip_match else "",
                "local_interface": local_match.group(1).strip() if local_match else "",
                "remote_interface": local_match.group(2).strip() if local_match else "",
            })
    return neighbors


def parse_access_vlans_from_interfaces(interfaces: Dict[str, Dict[str, Any]]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for _, data in interfaces.items():
        access_vlan = data.get("access_vlan")
        if access_vlan:
            counts[access_vlan] = counts.get(access_vlan, 0) + 1
    return counts


def audit_config(hostname: str, ip: str, outputs: Dict[str, str]) -> Dict[str, Any]:
    findings: List[Dict[str, str]] = []
    running_config = outputs.get("running_config", "")
    vlan_output = outputs.get("vlan_brief", "")
    trunk_output = outputs.get("int_trunk", "")
    cdp_output = outputs.get("cdp_detail", "")

    interfaces = parse_interfaces_with_description(running_config)
    vlans = parse_vlan_brief(vlan_output)
    trunks = parse_trunks(trunk_output)
    neighbors = parse_cdp_neighbors(cdp_output)

    syslog_hosts = extract_syslog_hosts(running_config)
    ntp_servers = extract_ntp_servers(running_config)
    tacacs_servers = extract_tacacs_servers(running_config)
    usernames = extract_usernames(running_config)
    snmp_communities = extract_snmp_communities(running_config)
    access_vlan_usage = parse_access_vlans_from_interfaces(interfaces)

    for host in syslog_hosts:
        if host not in APPROVED_SYSLOG_SERVERS:
            findings.append({
                "severity": "medium",
                "category": "syslog",
                "message": f"Non-standard syslog host detected: {host}"
            })

    if not syslog_hosts:
        findings.append({
            "severity": "high",
            "category": "syslog",
            "message": "No syslog host configured"
        })

    for server in ntp_servers:
        if server not in APPROVED_NTP_SERVERS:
            findings.append({
                "severity": "medium",
                "category": "ntp",
                "message": f"Non-standard NTP server detected: {server}"
            })

    if not ntp_servers:
        findings.append({
            "severity": "high",
            "category": "ntp",
            "message": "No NTP server configured"
        })

    for server in tacacs_servers:
        if server not in APPROVED_TACACS_SERVERS:
            findings.append({
                "severity": "medium",
                "category": "aaa",
                "message": f"Non-standard TACACS server detected: {server}"
            })

    for user in usernames:
        if user in FORBIDDEN_USERNAMES:
            findings.append({
                "severity": "high",
                "category": "local_user",
                "message": f"Forbidden or temporary local username present: {user}"
            })

    if snmp_communities:
        for community in snmp_communities:
            findings.append({
                "severity": "medium",
                "category": "snmp",
                "message": f"SNMP community string present: {community}"
            })

    for intf, data in interfaces.items():
        if data["shutdown"] and data["description"]:
            findings.append({
                "severity": "low",
                "category": "interface_shutdown",
                "message": f"{intf} is shutdown but still has description: {data['description']}"
            })

        if not data["description"] and not data["shutdown"]:
            if re.match(r"^(GigabitEthernet|TenGigabitEthernet|FastEthernet|Gig|Te)", intf):
                findings.append({
                    "severity": "low",
                    "category": "description",
                    "message": f"{intf} has no description"
                })

        if data["switchport_mode"] == "trunk" and not data["trunk_allowed"]:
            findings.append({
                "severity": "medium",
                "category": "trunk",
                "message": f"{intf} is trunk but has no explicit allowed VLAN list"
            })

    for vlan_id, vlan_name in vlans.items():
        if vlan_id in IGNORE_UNUSED_VLANS:
            continue

        if vlan_id not in access_vlan_usage:
            findings.append({
                "severity": "low",
                "category": "vlan",
                "message": f"VLAN {vlan_id} ({vlan_name}) has no access ports configured and may be unused"
            })

    if not neighbors:
        findings.append({
            "severity": "low",
            "category": "topology",
            "message": "No CDP neighbors found"
        })

    summary = {
        "hostname": hostname,
        "ip": ip,
        "syslog_hosts": syslog_hosts,
        "ntp_servers": ntp_servers,
        "tacacs_servers": tacacs_servers,
        "usernames": usernames,
        "snmp_communities": snmp_communities,
        "interfaces_count": len(interfaces),
        "vlan_count": len(vlans),
        "trunk_count": len(trunks),
        "neighbor_count": len(neighbors),
        "findings_count": len(findings),
        "findings": findings,
    }
    return summary


def collect_device(ip: str) -> Dict[str, Any]:
    result: Dict[str, Any] = {
        "ip": ip,
        "status": "failed",
        "hostname": ip,
        "error": "",
        "outputs": {},
        "audit": {},
    }

    device = {
        "device_type": DEVICE_TYPE,
        "host": ip,
        "username": USERNAME,
        "password": PASSWORD,
        "secret": SECRET,
        "fast_cli": False,
    }

    try:
        with ConnectHandler(**device) as conn:
            conn.send_command("terminal length 0")
            if SECRET:
                try:
                    conn.enable()
                except Exception:
                    pass

            outputs = {}
            for key, cmd in COMMANDS.items():
                outputs[key] = conn.send_command(
                    cmd,
                    expect_string=r"#|\>",
                    read_timeout=90,
                    strip_prompt=False,
                    strip_command=False,
                )

            hostname = extract_hostname(
                outputs.get("running_config", ""),
                outputs.get("version", ""),
                ip,
            )

            result["status"] = "success"
            result["hostname"] = hostname
            result["outputs"] = outputs
            result["audit"] = audit_config(hostname, ip, outputs)

            safe_host = sanitize_filename(hostname)
            for key, content in outputs.items():
                save_text(RAW_DIR / safe_host / f"{key}.txt", content)

            save_text(
                REPORTS_DIR / f"{safe_host}_audit.json",
                json.dumps(result["audit"], indent=2),
            )

    except (NetmikoTimeoutException, NetmikoAuthenticationException) as e:
        result["error"] = f"{type(e).__name__}: {str(e)}"
    except Exception as e:
        result["error"] = f"{type(e).__name__}: {str(e)}"

    return result


def write_summary(results: List[Dict[str, Any]]) -> None:
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    summary_csv = REPORTS_DIR / "audit_summary.csv"
    findings_csv = REPORTS_DIR / "audit_findings.csv"
    full_json = REPORTS_DIR / "full_results.json"

    with open(summary_csv, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=[
                "ip",
                "hostname",
                "status",
                "error",
                "findings_count",
                "interfaces_count",
                "vlan_count",
                "trunk_count",
                "neighbor_count",
                "syslog_hosts",
                "ntp_servers",
                "tacacs_servers",
                "usernames",
            ],
        )
        writer.writeheader()

        for r in results:
            audit = r.get("audit", {})
            writer.writerow({
                "ip": r.get("ip", ""),
                "hostname": r.get("hostname", ""),
                "status": r.get("status", ""),
                "error": r.get("error", ""),
                "findings_count": audit.get("findings_count", 0),
                "interfaces_count": audit.get("interfaces_count", 0),
                "vlan_count": audit.get("vlan_count", 0),
                "trunk_count": audit.get("trunk_count", 0),
                "neighbor_count": audit.get("neighbor_count", 0),
                "syslog_hosts": ",".join(audit.get("syslog_hosts", [])),
                "ntp_servers": ",".join(audit.get("ntp_servers", [])),
                "tacacs_servers": ",".join(audit.get("tacacs_servers", [])),
                "usernames": ",".join(audit.get("usernames", [])),
            })

    with open(findings_csv, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["ip", "hostname", "severity", "category", "message"],
        )
        writer.writeheader()

        for r in results:
            audit = r.get("audit", {})
            for finding in audit.get("findings", []):
                writer.writerow({
                    "ip": r.get("ip", ""),
                    "hostname": r.get("hostname", ""),
                    "severity": finding.get("severity", ""),
                    "category": finding.get("category", ""),
                    "message": finding.get("message", ""),
                })

    save_text(full_json, json.dumps(results, indent=2))


def main() -> None:
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    if not Path(INPUT_FILE).exists():
        print(f"Input file not found: {INPUT_FILE}")
        sys.exit(1)

    ips = load_ips(INPUT_FILE)
    if not ips:
        print("No IPs found in input file.")
        sys.exit(1)

    results: List[Dict[str, Any]] = []

    print(f"Starting audit for {len(ips)} devices...")

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        future_map = {executor.submit(collect_device, ip): ip for ip in ips}

        for future in as_completed(future_map):
            ip = future_map[future]
            try:
                result = future.result()
                results.append(result)
                print(
                    f"[{result['status'].upper()}] {ip} -> "
                    f"{result.get('hostname', ip)} "
                    f"{'- ' + result['error'] if result.get('error') else ''}"
                )
            except Exception as e:
                results.append({
                    "ip": ip,
                    "hostname": ip,
                    "status": "failed",
                    "error": f"{type(e).__name__}: {str(e)}",
                    "outputs": {},
                    "audit": {},
                })
                print(f"[FAILED] {ip} -> {type(e).__name__}: {str(e)}")

    write_summary(results)
    print(f"Done. Reports saved under: {REPORTS_DIR.resolve()}")


if __name__ == "__main__":
    main()
