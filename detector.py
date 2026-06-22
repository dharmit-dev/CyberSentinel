"""
CyberSentinel — Hybrid Threat Detector
Combines:
  1. Rule-based detection (fast, deterministic)
  2. AI anomaly detection (Isolation Forest, learned)
  3. Explainability engine (human-readable threat reasons)
"""

from collections import defaultdict
from datetime import datetime
import time

try:
    from incident_logger import logger as incident_logger
except ImportError:
    incident_logger = None

# ── AI engine (required)
try:
    from ai_detector import analyze_packet as ai_analyze, get_ai_status
    _AI_AVAILABLE = True
except ImportError as e:
    print(f"[Detector] WARNING: ai_detector not available — {e}")
    _AI_AVAILABLE = False
    def ai_analyze(p): return {"anomaly_score":0,"confidence":0,"severity":"NORMAL","status":"AI unavailable","model_trained":False,"packets_seen":0,"last_detection":"—"}
    def get_ai_status(): return {"anomaly_score":0,"confidence":0,"severity":"NORMAL","status":"AI unavailable","model_trained":False,"packets_seen":0,"last_detection":"—"}

# ── Explainability engine (optional — graceful fallback)
try:
    from threat_explainer import explain, update_ip_history
    _EXPLAINER_AVAILABLE = True
except ImportError as e:
    print(f"[Detector] WARNING: threat_explainer not available — {e}")
    _EXPLAINER_AVAILABLE = False
    def explain(packet, ai_score, ai_severity, ai_confidence):
        return {"category":"UNKNOWN_ANOMALY","category_label":"Unknown Anomaly",
                "reason":f"Anomaly detected from {packet.get('src_ip','?')} — score:{ai_score:.2f}",
                "indicators":[],"score":ai_score,"severity":ai_severity,
                "confidence":ai_confidence,"mitre_tactic":"—","src_ip":packet.get("src_ip","?")}
    def update_ip_history(packet): pass

# ─────────────────────────────────────────
#  STATE
# ─────────────────────────────────────────
threat_log: list[dict] = []

COOLDOWN_SECONDS = 15
threat_dedup_cache: dict = {}


# Port scan tracker: src_ip → {ports, first_seen}
port_tracker: dict = defaultdict(lambda: {"ports": set(), "time": time.time()})

# SYN flood tracker: src_ip → {count, time}
syn_tracker: dict = defaultdict(lambda: {"count": 0, "time": time.time()})

# Known suspicious ports → description
SUSPICIOUS_PORTS = {
    22:    "SSH Brute Force Attempt",
    23:    "Telnet Attack",
    3389:  "RDP Exploit Attempt",
    1433:  "SQL Server Attack",
    4444:  "Metasploit Reverse Shell",
    6666:  "Malware C2 Channel",
    8080:  "Proxy / Web Attack",
    9001:  "Tor Relay",
    31337: "Back Orifice Trojan",
    1337:  "Elite Hacker Port",
    445:   "SMB / WannaCry Vector",
    135:   "RPC Exploit",
    5900:  "VNC Remote Access",
    6379:  "Redis Exposed",
    27017: "MongoDB Exposed",
}

# Known bad IPs
SUSPICIOUS_IPS = ["0.0.0.0", "255.255.255.255"]

# AI anomaly score threshold to raise a threat
AI_THREAT_THRESHOLD = 0.45


# ─────────────────────────────────────────
#  RULE-BASED DETECTORS
# ─────────────────────────────────────────
def detect_syn_flood(src_ip: str, protocol: str) -> bool:
    if protocol != "TCP":
        return False
    tracker = syn_tracker[src_ip]
    now = time.time()

    if now - tracker["time"] > 2:
        tracker["count"] = 0
        tracker["time"] = now

    tracker["count"] += 1

    if tracker["count"] >= 20:
        add_threat(
            threat_type="SYN FLOOD",
            src_ip=src_ip,
            details=f"High rate of TCP packets from {src_ip} (>20 pkts/2s)",
            severity="HIGH",
            source="RULE",
        )
        tracker["count"] = 0
        return True
    return False


def detect_port_scan(src_ip: str, dst_port: int) -> bool:
    tracker = port_tracker[src_ip]
    now     = time.time()

    if now - tracker["time"] > 5:
        tracker["ports"] = set()
        tracker["time"]  = now

    tracker["ports"].add(dst_port)

    if len(tracker["ports"]) >= 10:
        add_threat(
            threat_type="PORT SCAN DETECTED",
            src_ip=src_ip,
            details=f"Scanned {len(tracker['ports'])} ports in <5 seconds (Nmap signature)",
            severity="HIGH",
            source="RULE",
        )
        tracker["ports"] = set()
        return True
    return False


def detect_suspicious_port(src_ip: str, dst_port: int) -> bool:
    if dst_port in SUSPICIOUS_PORTS:
        add_threat(
            threat_type="SUSPICIOUS PORT ACCESS",
            src_ip=src_ip,
            details=f"Port {dst_port} — {SUSPICIOUS_PORTS[dst_port]}",
            severity="MEDIUM",
            source="RULE",
        )
        return True
    return False


def detect_suspicious_ip(src_ip: str) -> bool:
    if src_ip in SUSPICIOUS_IPS:
        add_threat(
            threat_type="MALICIOUS IP DETECTED",
            src_ip=src_ip,
            details="IP matches known malicious address",
            severity="CRITICAL",
            source="RULE",
        )
        return True
    return False


# ─────────────────────────────────────────
#  AI-BASED DETECTOR
# ─────────────────────────────────────────
def detect_ai_anomaly(packet: dict, ai_result: dict) -> bool:
    """
    Raise a threat if AI anomaly score exceeds threshold.
    Only fires for MEDIUM / HIGH / CRITICAL severities.
    """
    severity = ai_result.get("severity", "NORMAL")
    score    = ai_result.get("anomaly_score", 0.0)
    conf     = ai_result.get("confidence", 0.0)

    if severity in ("MEDIUM", "HIGH", "CRITICAL"):
        add_threat(
            threat_type=f"AI ANOMALY — {severity}",
            src_ip=packet.get("src_ip", "unknown"),
            details=(
                f"Isolation Forest flagged abnormal traffic pattern · "
                f"Anomaly Score: {score:.2f} · Confidence: {conf:.1f}%"
            ),
            severity=severity,
            source="AI",
            anomaly_score=score,
            confidence=conf,
        )
        return True
    return False


# ─────────────────────────────────────────
#  MAIN ANALYSIS FUNCTION
# ─────────────────────────────────────────
def analyze_packet(packet_data: dict) -> dict:
    """
    Run full hybrid detection on a single packet.
    NEVER throws — all errors are caught internally.
    Returns AI result dict with explanation attached.
    """
    src_ip = packet_data.get("src_ip", "")
    port   = int(packet_data.get("port", 0) or 0)

    # ── 1. Always update explainer history
    try:
        update_ip_history(packet_data)
    except Exception:
        pass

    # ── 2. Rule-based checks
    try:
        detect_suspicious_ip(src_ip)
        detect_suspicious_port(src_ip, port)
        detect_port_scan(src_ip, port)
        detect_syn_flood(src_ip, packet_data.get("protocol", "OTHER"))
    except Exception as e:
        print(f"[Detector] Rule check error: {e}")

    # ── 3. AI anomaly detection
    try:
        ai_result = ai_analyze(packet_data)
    except Exception as e:
        print(f"[Detector] AI error: {e}")
        ai_result = {
            "anomaly_score": 0.0, "confidence": 0.0,
            "severity": "NORMAL", "status": "AI error",
            "model_trained": False, "packets_seen": 0,
            "last_detection": "—",
        }

    # ── 4. Generate explanation + raise AI threat if warranted
    try:
        if ai_result.get("model_trained") and ai_result.get("severity","NORMAL") != "NORMAL":
            explanation = explain(
                packet      = packet_data,
                ai_score    = ai_result.get("anomaly_score", 0.0),
                ai_severity = ai_result.get("severity", "NORMAL"),
                ai_confidence = ai_result.get("confidence", 0.0),
            )
            ai_result["explanation"] = explanation
            add_threat(
                threat_type   = explanation.get("category_label", "AI Anomaly"),
                src_ip        = src_ip,
                details       = explanation.get("reason", "AI flagged anomalous traffic"),
                severity      = ai_result["severity"],
                source        = "AI",
                anomaly_score = ai_result.get("anomaly_score", 0.0),
                confidence    = ai_result.get("confidence", 0.0),
                explanation   = explanation,
            )
    except Exception as e:
        print(f"[Detector] Explanation error: {e}")

    return ai_result


# ─────────────────────────────────────────
#  THREAT LOG MANAGEMENT
# ─────────────────────────────────────────
def add_threat(
    threat_type: str,
    src_ip: str,
    details: str,
    severity: str = "MEDIUM",
    source: str = "RULE",
    anomaly_score: float = 0.0,
    confidence: float = 0.0,
    explanation: dict = None,
):
    now = time.time()
    cache_key = f"{threat_type}_{src_ip}"

    # Deduplication logic
    if cache_key in threat_dedup_cache:
        cached = threat_dedup_cache[cache_key]
        if now - cached["last_seen"] < COOLDOWN_SECONDS:
            # Inside cooldown window: merge instead of duplicating
            cached["last_seen"] = now
            existing_threat = cached["incident"]
            
            # Increment occurrence count
            count = existing_threat.get("count", 1) + 1
            existing_threat["count"] = count
            new_time = datetime.now().strftime("%H:%M:%S")
            existing_threat["time"] = new_time
            
            # Severity escalation
            new_severity = existing_threat["severity"]
            if count >= 50:
                new_severity = "CRITICAL"
            elif count >= 25 and new_severity in ("LOW", "MEDIUM"):
                new_severity = "HIGH"
            elif count >= 10 and new_severity == "LOW":
                new_severity = "MEDIUM"
                
            existing_threat["severity"] = new_severity
            
            # Update the persistent layer if available
            if incident_logger and "id" in existing_threat:
                incident_logger.update_incident_data(existing_threat["id"], count, new_time, new_severity)
                
            return  # Stop execution, do not append to threat_log
            
    # If not deduplicated, create new incident
    threat = {
        "time":          datetime.now().strftime("%H:%M:%S"),
        "type":          threat_type,
        "src_ip":        src_ip,
        "details":       details,
        "severity":      severity,
        "source":        source,
        "anomaly_score": round(anomaly_score, 4),
        "confidence":    round(confidence, 1),
        "explanation":   explanation or {},
        "count":         1,
    }
    
    if incident_logger:
        persisted = incident_logger.log_incident(threat)
        threat["id"] = persisted["id"]
        
    threat_log.append(threat)
    if len(threat_log) > 100:
        threat_log.pop(0)
        
    # Add to deduplication cache
    threat_dedup_cache[cache_key] = {"last_seen": now, "incident": threat}

    icons = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🔵"}
    icon  = icons.get(severity, "⚪")
    tag   = f"[{source}]"
    cat   = explanation.get("category_label", "") if explanation else ""
    try:
        print(f"{icon} {tag} {severity} — {threat_type} | {cat} | {src_ip}")
    except Exception:
        print(f"[*] {tag} {severity} - {threat_type} | {cat} | {src_ip}")


def get_threats() -> list[dict]:
    return threat_log


def get_stats() -> dict:
    total    = len(threat_log)
    critical = sum(1 for t in threat_log if t["severity"] == "CRITICAL")
    high     = sum(1 for t in threat_log if t["severity"] == "HIGH")
    medium   = sum(1 for t in threat_log if t["severity"] == "MEDIUM")
    low      = sum(1 for t in threat_log if t["severity"] == "LOW")
    ai_count = sum(1 for t in threat_log if t.get("source") == "AI")

    return {
        "total":    total,
        "critical": critical,
        "high":     high,
        "medium":   medium,
        "low":      low,
        "ai_count": ai_count,
    }