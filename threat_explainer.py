"""
CyberSentinel — Threat Explainability Engine
Generates human-readable explanations for every detected anomaly.
Hybrid approach: AI score + rule-based pattern matching.
"""

from collections import defaultdict, deque
import time

# ─────────────────────────────────────────
#  THREAT CATEGORIES
# ─────────────────────────────────────────
CATEGORIES = {
    "SYN_FLOOD":         "SYN Flood Attack",
    "PORT_SCAN":         "Port Scanning / Reconnaissance",
    "BURST_TRAFFIC":     "Suspicious Burst Traffic",
    "RECON":             "Network Reconnaissance",
    "PROTOCOL_ABUSE":    "Protocol Abuse",
    "BEACONING":         "Potential C2 Beaconing",
    "BRUTE_FORCE":       "Brute Force Attempt",
    "DATA_EXFIL":        "Potential Data Exfiltration",
    "DNS_ABUSE":         "DNS Abuse / Tunneling",
    "UNKNOWN_ANOMALY":   "Unknown Anomaly",
}

# ─────────────────────────────────────────
#  SLIDING WINDOW STATE PER SOURCE IP
# ─────────────────────────────────────────
_ip_history: dict[str, dict] = defaultdict(lambda: {
    "timestamps":    deque(maxlen=500),
    "ports":         set(),
    "protocols":     deque(maxlen=200),
    "sizes":         deque(maxlen=200),
    "syn_count":     0,
    "last_syn_reset": time.time(),
    "dst_ips":       set(),
})

WINDOW = 60   # seconds for frequency analysis
BURST_WIN = 3 # seconds for burst detection


# ─────────────────────────────────────────
#  FEATURE SNAPSHOT (used by explainer)
# ─────────────────────────────────────────
def update_ip_history(packet: dict):
    """Track per-IP packet history for pattern analysis."""
    src  = packet.get("src_ip", "")
    dst  = packet.get("dst_ip", "")
    port = int(packet.get("port", 0))
    proto= packet.get("protocol", "OTHER")
    size = int(packet.get("size", 0))
    now  = time.time()

    h = _ip_history[src]
    h["timestamps"].append(now)
    h["ports"].add(port)
    h["protocols"].append(proto)
    h["sizes"].append(size)
    h["dst_ips"].add(dst)

    # SYN approximation: TCP packets smaller than 80 bytes (handshake-size)
    if proto == "TCP" and size < 80:
        if now - h["last_syn_reset"] > 10:
            h["syn_count"] = 0
            h["last_syn_reset"] = now
        h["syn_count"] += 1


def _recent_pps(src_ip: str, window: float = WINDOW) -> float:
    """Packets per second from this IP in the given window."""
    now  = time.time()
    ts   = _ip_history[src_ip]["timestamps"]
    cut  = now - window
    recent = sum(1 for t in ts if t > cut)
    return recent / window


def _burst_count(src_ip: str) -> int:
    """Packets in the last BURST_WIN seconds."""
    now = time.time()
    ts  = _ip_history[src_ip]["timestamps"]
    return sum(1 for t in ts if t > now - BURST_WIN)


# ─────────────────────────────────────────
#  PATTERN DETECTORS → (category, reason)
# ─────────────────────────────────────────
def _check_syn_flood(src_ip: str, packet: dict) -> tuple[str, str] | None:
    h = _ip_history[src_ip]
    if h["syn_count"] >= 20 and packet.get("protocol") == "TCP":
        return (
            "SYN_FLOOD",
            f"Detected {h['syn_count']} TCP SYN-sized packets in <10 seconds from {src_ip}. "
            f"This pattern matches a SYN flood attack designed to exhaust server resources."
        )
    return None


def _check_port_scan(src_ip: str) -> tuple[str, str] | None:
    unique = len(_ip_history[src_ip]["ports"])
    if unique >= 10:
        return (
            "PORT_SCAN",
            f"Source IP {src_ip} accessed {unique} unique destination ports. "
            f"Sequential or scattered port access is a classic Nmap/reconnaissance signature."
        )
    return None


def _check_burst(src_ip: str) -> tuple[str, str] | None:
    burst = _burst_count(src_ip)
    pps   = _recent_pps(src_ip, window=BURST_WIN)
    if burst >= 15:
        return (
            "BURST_TRAFFIC",
            f"{burst} packets sent from {src_ip} in {BURST_WIN} seconds "
            f"({pps:.1f} pkt/s). Abnormal burst rate suggests an automated attack or DDoS tool."
        )
    return None


def _check_beaconing(src_ip: str) -> tuple[str, str] | None:
    """Detect regular-interval communication (C2 beaconing pattern)."""
    ts = list(_ip_history[src_ip]["timestamps"])
    if len(ts) < 8:
        return None
    # Compute inter-arrival times
    iats = [ts[i+1] - ts[i] for i in range(len(ts)-1)]
    if not iats:
        return None
    avg_iat = sum(iats) / len(iats)
    variance = sum((x - avg_iat)**2 for x in iats) / len(iats)
    # Very low variance + regular timing → beaconing
    if 2.0 < avg_iat < 60.0 and variance < 0.5:
        return (
            "BEACONING",
            f"Traffic from {src_ip} shows highly regular intervals "
            f"(avg {avg_iat:.1f}s, variance {variance:.3f}). "
            f"This regularity matches command-and-control (C2) beaconing behavior."
        )
    return None


def _check_brute_force(src_ip: str, packet: dict) -> tuple[str, str] | None:
    port  = int(packet.get("port", 0))
    proto = packet.get("protocol", "TCP")
    pps   = _recent_pps(src_ip)
    BRUTE_PORTS = {22, 3389, 21, 23, 5900, 1433, 3306, 5432}

    if port in BRUTE_PORTS and proto == "TCP" and pps > 1.5:
        port_names = {22:"SSH",3389:"RDP",21:"FTP",23:"Telnet",5900:"VNC",
                      1433:"MSSQL",3306:"MySQL",5432:"PostgreSQL"}
        svc = port_names.get(port, f"port {port}")
        return (
            "BRUTE_FORCE",
            f"High-frequency TCP connections to {svc} (port {port}) from {src_ip} "
            f"at {pps:.1f} pkt/s. Consistent with automated brute-force credential stuffing."
        )
    return None


def _check_data_exfil(src_ip: str, packet: dict) -> tuple[str, str] | None:
    sizes = list(_ip_history[src_ip]["sizes"])
    if len(sizes) < 5:
        return None
    avg_size = sum(sizes) / len(sizes)
    if avg_size > 1200 and _recent_pps(src_ip) > 2.0:
        return (
            "DATA_EXFIL",
            f"Unusually large average packet size ({avg_size:.0f} bytes) with high frequency "
            f"from {src_ip}. Large outbound payloads at high rate may indicate data exfiltration."
        )
    return None


def _check_protocol_abuse(src_ip: str, packet: dict) -> tuple[str, str] | None:
    proto = packet.get("protocol", "")
    port  = int(packet.get("port", 0))
    size  = int(packet.get("size", 0))

    # Large ICMP → potential ICMP tunnel
    if proto == "ICMP" and size > 500:
        return (
            "PROTOCOL_ABUSE",
            f"Oversized ICMP packet ({size} bytes) from {src_ip}. "
            f"Standard ICMP is ≤84 bytes. Large ICMP may indicate tunneling or Ping of Death."
        )
    # DNS on non-standard port
    if port == 53 and proto == "TCP" and size > 512:
        return (
            "DNS_ABUSE",
            f"Large DNS-over-TCP packet ({size} bytes) from {src_ip}. "
            f"DNS packets >512 bytes on TCP may indicate DNS tunneling for data exfiltration."
        )
    return None


def _check_recon(src_ip: str) -> tuple[str, str] | None:
    h       = _ip_history[src_ip]
    pps     = _recent_pps(src_ip)
    unique_dst = len(h["dst_ips"])

    if unique_dst >= 8 and pps < 0.5:
        return (
            "RECON",
            f"Source {src_ip} contacted {unique_dst} unique destination IPs at low rate ({pps:.2f} pkt/s). "
            f"Slow, wide-spread probing is a stealth reconnaissance technique to evade rate-based IDS."
        )
    return None


# ─────────────────────────────────────────
#  MAIN EXPLAINER
# ─────────────────────────────────────────
def explain(
    packet:     dict,
    ai_score:   float,
    ai_severity: str,
    ai_confidence: float,
) -> dict:
    """
    Generate a full structured explanation for a detected anomaly.

    Returns:
        {
          category:    str,   # threat category key
          category_label: str,
          reason:      str,   # human-readable explanation
          indicators:  list[str],  # bullet-point evidence
          score:       float,
          severity:    str,
          confidence:  float,
          mitre_tactic: str,  # rough MITRE ATT&CK mapping
        }
    """
    src_ip = packet.get("src_ip", "unknown")

    # Update history first
    update_ip_history(packet)

    # Run pattern detectors in priority order
    detectors = [
        lambda: _check_syn_flood(src_ip, packet),
        lambda: _check_brute_force(src_ip, packet),
        lambda: _check_port_scan(src_ip),
        lambda: _check_burst(src_ip),
        lambda: _check_beaconing(src_ip),
        lambda: _check_data_exfil(src_ip, packet),
        lambda: _check_protocol_abuse(src_ip, packet),
        lambda: _check_recon(src_ip),
    ]

    category = "UNKNOWN_ANOMALY"
    reason   = (
        f"AI anomaly detection flagged traffic from {src_ip} with score {ai_score:.2f}. "
        f"No specific rule pattern matched. May indicate novel or complex attack behavior."
    )

    for detector in detectors:
        result = detector()
        if result:
            category, reason = result
            break

    # Build evidence indicators
    h          = _ip_history[src_ip]
    pps        = _recent_pps(src_ip)
    burst      = _burst_count(src_ip)
    unique_ports = len(h["ports"])
    protocols  = list(h["protocols"])
    proto_dist = {p: protocols.count(p) for p in set(protocols)}

    indicators = [
        f"Source IP: {src_ip}",
        f"Packets/sec (60s window): {pps:.2f}",
        f"Burst count (last 3s): {burst}",
        f"Unique ports accessed: {unique_ports}",
        f"Protocol distribution: {', '.join(f'{k}:{v}' for k,v in proto_dist.items())}",
        f"Unique destination IPs: {len(h['dst_ips'])}",
        f"AI Anomaly Score: {ai_score:.3f}",
        f"AI Confidence: {ai_confidence:.1f}%",
    ]

    # Rough MITRE ATT&CK mapping
    mitre_map = {
        "SYN_FLOOD":      "T1499 — Endpoint Denial of Service",
        "PORT_SCAN":      "T1046 — Network Service Scanning",
        "BURST_TRAFFIC":  "T1498 — Network Denial of Service",
        "RECON":          "T1595 — Active Scanning",
        "PROTOCOL_ABUSE": "T1095 — Non-Standard Port",
        "BEACONING":      "T1071 — Application Layer Protocol (C2)",
        "BRUTE_FORCE":    "T1110 — Brute Force",
        "DATA_EXFIL":     "T1048 — Exfiltration Over Alt Protocol",
        "DNS_ABUSE":      "T1071.004 — DNS Tunneling",
        "UNKNOWN_ANOMALY":"T1040 — Network Sniffing / Unknown",
    }

    return {
        "category":       category,
        "category_label": CATEGORIES.get(category, "Unknown Threat"),
        "reason":         reason,
        "indicators":     indicators,
        "score":          round(ai_score, 4),
        "severity":       ai_severity,
        "confidence":     round(ai_confidence, 1),
        "mitre_tactic":   mitre_map.get(category, "Unknown"),
        "src_ip":         src_ip,
        "packet_info": {
            "protocol": packet.get("protocol", "—"),
            "port":     packet.get("port", 0),
            "size":     packet.get("size", 0),
            "time":     packet.get("time", "—"),
        },
    }