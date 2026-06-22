"""
CyberSentinel — Threat Response Engine
Handles: Block IP, Ignore Alert, Investigate, Whitelist
Platform-aware: Windows (netsh) + Linux (iptables)
"""

import subprocess
import platform
import threading
import logging
from datetime import datetime

try:
    from incident_logger import logger as incident_logger
except ImportError:
    incident_logger = None

# ─────────────────────────────────────────
#  LOGGING
# ─────────────────────────────────────────
logging.basicConfig(
    filename="cybersentinel_response.log",
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
log = logging.getLogger("response")


# ─────────────────────────────────────────
#  STATE STORES
# ─────────────────────────────────────────
blocked_ips:    dict[str, dict] = {}   # ip → {time, rule_name, reason}
ignored_alerts: dict[str, dict] = {}   # key → {time, threat}
whitelist:      set[str]        = set()
response_log:   list[dict]      = []   # full action history


# ─────────────────────────────────────────
#  PLATFORM DETECTION
# ─────────────────────────────────────────
IS_WINDOWS = platform.system() == "Windows"
IS_LINUX   = platform.system() == "Linux"


# ─────────────────────────────────────────
#  FIREWALL HELPERS
# ─────────────────────────────────────────
def _block_windows(ip: str) -> tuple[bool, str]:
    """Block IP using Windows Firewall (netsh advfirewall)."""
    rule_name = f"CyberSentinel_BLOCK_{ip.replace('.', '_')}"
    cmd_in = [
        "netsh", "advfirewall", "firewall", "add", "rule",
        f"name={rule_name}_IN",
        "dir=in", "action=block",
        f"remoteip={ip}",
        "enable=yes",
        "description=Blocked by CyberSentinel threat response",
    ]
    cmd_out = [
        "netsh", "advfirewall", "firewall", "add", "rule",
        f"name={rule_name}_OUT",
        "dir=out", "action=block",
        f"remoteip={ip}",
        "enable=yes",
        "description=Blocked by CyberSentinel threat response",
    ]
    try:
        r1 = subprocess.run(cmd_in,  capture_output=True, text=True, timeout=10)
        r2 = subprocess.run(cmd_out, capture_output=True, text=True, timeout=10)
        if r1.returncode == 0 and r2.returncode == 0:
            return True, f"Windows Firewall rule '{rule_name}' created (IN+OUT)"
        else:
            err = r1.stderr or r2.stderr or "Unknown error"
            return False, f"netsh error: {err.strip()}"
    except Exception as e:
        return False, f"Exception: {str(e)}"


def _unblock_windows(ip: str) -> tuple[bool, str]:
    rule_name = f"CyberSentinel_BLOCK_{ip.replace('.', '_')}"
    for direction in ["IN", "OUT"]:
        subprocess.run([
            "netsh", "advfirewall", "firewall", "delete", "rule",
            f"name={rule_name}_{direction}",
        ], capture_output=True, timeout=10)
    return True, f"Windows Firewall rule removed for {ip}"


def _block_linux(ip: str) -> tuple[bool, str]:
    """Block IP using iptables."""
    try:
        r1 = subprocess.run(
            ["iptables", "-I", "INPUT",  "-s", ip, "-j", "DROP"],
            capture_output=True, text=True, timeout=10
        )
        r2 = subprocess.run(
            ["iptables", "-I", "OUTPUT", "-d", ip, "-j", "DROP"],
            capture_output=True, text=True, timeout=10
        )
        if r1.returncode == 0 and r2.returncode == 0:
            return True, f"iptables DROP rule applied for {ip} (INPUT+OUTPUT)"
        return False, r1.stderr or r2.stderr
    except Exception as e:
        return False, f"Exception: {str(e)}"


def _unblock_linux(ip: str) -> tuple[bool, str]:
    try:
        subprocess.run(["iptables", "-D", "INPUT",  "-s", ip, "-j", "DROP"],
                       capture_output=True, timeout=10)
        subprocess.run(["iptables", "-D", "OUTPUT", "-d", ip, "-j", "DROP"],
                       capture_output=True, timeout=10)
        return True, f"iptables rules removed for {ip}"
    except Exception as e:
        return False, str(e)


# ─────────────────────────────────────────
#  PUBLIC RESPONSE ACTIONS
# ─────────────────────────────────────────
def block_ip(ip: str, reason: str = "Manual block") -> dict:
    """
    Block a source IP via OS firewall.
    Returns action result dict.
    """
    if ip in whitelist:
        return _response_result("BLOCK_IP", ip, False,
                                "IP is whitelisted — blocking skipped")

    if ip in blocked_ips:
        return _response_result("BLOCK_IP", ip, False,
                                f"IP {ip} is already blocked")

    # Run firewall command in thread to avoid blocking Flask
    if IS_WINDOWS:
        success, message = _block_windows(ip)
    elif IS_LINUX:
        success, message = _block_linux(ip)
    else:
        # Simulate for unsupported platforms (macOS / dev)
        success = True
        message = f"[SIMULATED] Block rule applied for {ip} (platform: {platform.system()})"

    if success:
        blocked_ips[ip] = {
            "ip":       ip,
            "time":     datetime.now().strftime("%H:%M:%S"),
            "date":     datetime.now().strftime("%Y-%m-%d"),
            "reason":   reason,
            "message":  message,
        }
        log.info(f"BLOCKED {ip} — {reason} — {message}")
        if incident_logger:
            incident_logger.update_incident_status(ip, "BLOCKED", f"IP Blocked: {reason}")
    else:
        log.error(f"BLOCK FAILED {ip} — {message}")

    result = _response_result("BLOCK_IP", ip, success, message)
    _store_log(result, reason)
    return result


def unblock_ip(ip: str) -> dict:
    """Remove firewall block for an IP."""
    if ip not in blocked_ips:
        return _response_result("UNBLOCK_IP", ip, False, f"{ip} is not in blocked list")

    if IS_WINDOWS:
        success, message = _unblock_windows(ip)
    elif IS_LINUX:
        success, message = _unblock_linux(ip)
    else:
        success = True
        message = f"[SIMULATED] Block removed for {ip}"

    if success:
        del blocked_ips[ip]
        log.info(f"UNBLOCKED {ip} — {message}")

    result = _response_result("UNBLOCK_IP", ip, success, message)
    _store_log(result, "Manual unblock")
    return result


def ignore_alert(threat_key: str, threat: dict) -> dict:
    """Mark an alert as acknowledged / ignored."""
    ignored_alerts[threat_key] = {
        "threat":  threat,
        "time":    datetime.now().strftime("%H:%M:%S"),
        "date":    datetime.now().strftime("%Y-%m-%d"),
    }
    ip  = threat.get("src_ip", "unknown")
    msg = f"Alert acknowledged — {threat.get('type', 'Unknown')} from {ip}"
    log.info(f"IGNORED alert: {threat_key} — {msg}")
    if incident_logger:
        incident_logger.update_incident_by_key(threat_key, "IGNORED", "User acknowledged and ignored alert")
    result = _response_result("IGNORE_ALERT", ip, True, msg)
    _store_log(result, "User acknowledged")
    return result


def whitelist_ip(ip: str, reason: str = "User whitelisted") -> dict:
    """Add IP to whitelist so future detections are suppressed."""
    whitelist.add(ip)
    # Also unblock if currently blocked
    if ip in blocked_ips:
        unblock_ip(ip)
    log.info(f"WHITELISTED {ip} — {reason}")
    if incident_logger:
        incident_logger.update_incident_status(ip, "WHITELISTED", f"IP Whitelisted: {reason}")
    result = _response_result("WHITELIST_IP", ip, True,
                              f"IP {ip} added to whitelist — future alerts suppressed")
    _store_log(result, reason)
    return result


def investigate_threat(threat: dict) -> dict:
    """
    Build full investigation report for a threat.
    Returns enriched dict for the investigation modal.
    """
    ip  = threat.get("src_ip", "unknown")
    exp = threat.get("explanation", {})
    t_type = threat.get("type", "Unknown")

    category = exp.get("category_label", "Unknown")
    indicators = exp.get("indicators", [])
    mitre_tactic = exp.get("mitre_tactic", "—")

    # Intelligent mapping for realism
    if category == "Unknown" or not indicators or mitre_tactic == "—":
        t_type_upper = t_type.upper()
        if "PORT SCAN" in t_type_upper:
            if category == "Unknown": category = "Reconnaissance"
            if not indicators: indicators = ["Rapid sequential port access", "Multiple destination probes", "High TCP SYN frequency", "Short burst scanning behavior"]
            if mitre_tactic == "—": mitre_tactic = "TA0043 – Reconnaissance | T1595 – Active Scanning"
        elif "SYN FLOOD" in t_type_upper:
            if category == "Unknown": category = "Denial of Service (DoS)"
            if not indicators: indicators = ["Excessive SYN packets", "Connection exhaustion pattern", "High packet burst rate"]
            if mitre_tactic == "—": mitre_tactic = "TA0040 – Impact | T1498 – Network Denial of Service"
        elif "MALICIOUS IP" in t_type_upper or "SUSPICIOUS PORT" in t_type_upper:
            if category == "Unknown": category = "Known Threat Intelligence Match"
            if not indicators: indicators = ["Threat intel blacklist match", "Known suspicious IP reputation"]
            if mitre_tactic == "—": mitre_tactic = "TA0011 – Command and Control"
        elif "BURST" in t_type_upper:
            if category == "Unknown": category = "Traffic Anomaly"
            if not indicators: indicators = ["Unexpected traffic volume spike", "Deviation from historical baseline"]
            if mitre_tactic == "—": mitre_tactic = "TA0040 – Impact"
        elif "AI ANOMALY" in t_type_upper or "ANOMALY" in t_type_upper:
            if category == "Unknown": category = "Behavioral Anomaly Detection"
            if not indicators: indicators = ["High Isolation Forest anomaly score", "Unusual protocol/size/frequency combination"]
            if mitre_tactic == "—": mitre_tactic = "TA0040 – Impact | T1498 – Network Denial of Service"

    report = {
        "source_ip":      ip,
        "severity":       threat.get("severity", "UNKNOWN"),
        "type":           t_type,
        "time":           threat.get("time", "—"),
        "source":         threat.get("source", "RULE"),
        "anomaly_score":  threat.get("anomaly_score", 0.0),
        "confidence":     threat.get("confidence", 0.0),
        "details":        threat.get("details", "—"),
        "is_blocked":     ip in blocked_ips,
        "is_whitelisted": ip in whitelist,
        "is_ignored":     any(
            v["threat"].get("src_ip") == ip
            for v in ignored_alerts.values()
        ),
        # Explanation fields
        "category":       category,
        "reason":         exp.get("reason", threat.get("details", "—")),
        "indicators":     indicators,
        "mitre_tactic":   mitre_tactic,
        "packet_info":    exp.get("packet_info", {}),
        # History
        "block_info":     blocked_ips.get(ip, {}),
        "response_actions": [
            r for r in response_log if r.get("ip") == ip
        ][-10:],
    }
    return report


# ─────────────────────────────────────────
#  STATE GETTERS
# ─────────────────────────────────────────
def get_blocked_ips() -> dict:
    return blocked_ips


def get_response_log() -> list:
    return response_log[-50:]


def get_whitelist() -> list:
    return list(whitelist)


def is_blocked(ip: str) -> bool:
    return ip in blocked_ips


def is_whitelisted(ip: str) -> bool:
    return ip in whitelist


# ─────────────────────────────────────────
#  INTERNALS
# ─────────────────────────────────────────
def _response_result(action: str, ip: str, success: bool, message: str) -> dict:
    return {
        "action":  action,
        "ip":      ip,
        "success": success,
        "message": message,
        "time":    datetime.now().strftime("%H:%M:%S"),
    }


def _store_log(result: dict, reason: str):
    entry = {**result, "reason": reason}
    response_log.append(entry)
    if len(response_log) > 200:
        response_log.pop(0)