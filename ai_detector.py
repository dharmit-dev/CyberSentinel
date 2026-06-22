"""
CyberSentinel — AI-Powered Anomaly Detection Engine
Uses Isolation Forest for real-time network traffic anomaly detection.
"""

import time
import threading
import numpy as np
from collections import defaultdict, deque
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler


# ─────────────────────────────────────────
#  CONSTANTS
# ─────────────────────────────────────────
WARMUP_PACKETS   = 150   # packets needed before model trains
RETRAIN_INTERVAL = 300   # retrain every 5 minutes (seconds)
WINDOW_SIZE      = 60    # sliding window in seconds for frequency stats
MAX_HISTORY      = 2000  # max packets stored for training

# Anomaly score thresholds → severity
THRESHOLDS = {
    "CRITICAL": 0.80,
    "HIGH":     0.65,
    "MEDIUM":   0.45,
    "LOW":      0.25,
}

# Protocol encoding
PROTOCOL_MAP = {"TCP": 0, "UDP": 1, "ICMP": 2, "OTHER": 3}

# Ports considered suspicious
SUSPICIOUS_PORTS = {
    22, 23, 3389, 1433, 4444, 6666, 8080, 9001, 31337, 1337,
    445, 135, 137, 138, 139, 5900, 5901, 6379, 27017
}


# ─────────────────────────────────────────
#  FEATURE STATE (thread-safe)
# ─────────────────────────────────────────
_lock = threading.Lock()

# Sliding-window packet timestamps per IP
_ip_timestamps:   dict[str, deque] = defaultdict(lambda: deque(maxlen=500))
# Port access count per IP
_ip_ports:        dict[str, set]   = defaultdict(set)
# Destination port access count (global)
_port_count:      dict[int, int]   = defaultdict(int)
# Packet history for training: list of feature vectors
_feature_history: deque            = deque(maxlen=MAX_HISTORY)
# Inter-arrival times per source IP
_last_seen:       dict[str, float] = {}

# Model state
_model:   IsolationForest | None = None
_scaler:  StandardScaler         = StandardScaler()
_trained: bool                   = False
_packet_count: int               = 0
_last_retrain: float             = 0.0

# Latest AI result (for dashboard)
latest_ai_result: dict = {
    "anomaly_score":  0.0,
    "confidence":     0.0,
    "severity":       "NORMAL",
    "status":         "WARMING UP",
    "packets_seen":   0,
    "model_trained":  False,
    "last_detection": "—",
}


# ─────────────────────────────────────────
#  FEATURE EXTRACTION
# ─────────────────────────────────────────
def extract_features(packet: dict) -> np.ndarray | None:
    """
    Extract 9 numeric features from a single packet.
    Returns None if packet is malformed.
    """
    try:
        src_ip   = packet.get("src_ip", "")
        dst_ip   = packet.get("dst_ip", "")
        protocol = packet.get("protocol", "OTHER")
        size     = int(packet.get("size", 0))
        port     = int(packet.get("port", 0))
        now      = time.time()

        with _lock:
            # ── Feature 1: protocol (encoded)
            f_proto = PROTOCOL_MAP.get(protocol, 3)

            # ── Feature 2: packet size (bytes)
            f_size = size

            # ── Feature 3: is suspicious port (0/1)
            f_susp_port = 1 if port in SUSPICIOUS_PORTS else 0

            # ── Feature 4: source IP packet frequency (packets/sec in last 60s)
            ts = _ip_timestamps[src_ip]
            ts.append(now)
            cutoff = now - WINDOW_SIZE
            recent = sum(1 for t in ts if t > cutoff)
            f_src_freq = recent / WINDOW_SIZE  # packets per second

            # ── Feature 5: unique ports accessed by this src IP
            _ip_ports[src_ip].add(port)
            f_unique_ports = len(_ip_ports[src_ip])

            # ── Feature 6: destination port global hit count
            _port_count[port] += 1
            f_port_hits = min(_port_count[port], 1000)

            # ── Feature 7: inter-arrival time (seconds since last packet from this IP)
            if src_ip in _last_seen:
                f_iat = now - _last_seen[src_ip]
            else:
                f_iat = WINDOW_SIZE  # first packet — set to max window
            _last_seen[src_ip] = now

            # ── Feature 8: burst indicator (>5 packets in last 2s from same IP)
            burst_cutoff = now - 2.0
            burst_count  = sum(1 for t in ts if t > burst_cutoff)
            f_burst = min(burst_count, 100)

            # ── Feature 9: is loopback / multicast (unusual traffic pattern)
            f_special_dst = 1 if (
                dst_ip.startswith("224.") or
                dst_ip.startswith("239.") or
                dst_ip == "255.255.255.255" or
                dst_ip.startswith("0.")
            ) else 0

        return np.array([
            f_proto,       # 0  protocol type
            f_size,        # 1  packet size
            f_susp_port,   # 2  suspicious port flag
            f_src_freq,    # 3  src IP frequency (pps)
            f_unique_ports,# 4  unique ports per IP
            f_port_hits,   # 5  port popularity
            f_iat,         # 6  inter-arrival time
            f_burst,       # 7  burst packet count
            f_special_dst, # 8  special destination flag
        ], dtype=np.float32)

    except Exception as e:
        print(f"[AI] Feature extraction error: {e}")
        return None


# ─────────────────────────────────────────
#  MODEL TRAINING
# ─────────────────────────────────────────
def _train_model():
    """Train Isolation Forest on accumulated feature history."""
    global _model, _scaler, _trained, _last_retrain

    with _lock:
        if len(_feature_history) < WARMUP_PACKETS:
            return
        X = np.array(_feature_history)

    try:
        scaler = StandardScaler()
        X_scaled = scaler.fit_transform(X)

        model = IsolationForest(
            n_estimators=120,
            contamination=0.08,   # expect ~8% anomalous traffic
            max_samples="auto",
            bootstrap=False,
            random_state=42,
            n_jobs=-1,
        )
        model.fit(X_scaled)

        with _lock:
            _model   = model
            _scaler  = scaler
            _trained = True
            _last_retrain = time.time()

        print(f"[AI] Model trained on {len(X)} samples ✅")

    except Exception as e:
        print(f"[AI] Training error: {e}")


def _maybe_retrain():
    """Trigger retrain if enough time has passed."""
    global _last_retrain
    now = time.time()
    if now - _last_retrain > RETRAIN_INTERVAL:
        thread = threading.Thread(target=_train_model, daemon=True)
        thread.start()


# ─────────────────────────────────────────
#  ANOMALY SCORING
# ─────────────────────────────────────────
def _compute_anomaly_score(features: np.ndarray) -> float:
    """
    Returns anomaly score 0.0 → 1.0
    (0 = normal, 1 = highly anomalous)
    """
    with _lock:
        if not _trained or _model is None:
            return 0.0

        try:
            x = _scaler.transform(features.reshape(1, -1))
            # score_samples returns negative values:
            # more negative = more anomalous
            raw_score = _model.score_samples(x)[0]

            # Isolation Forest typical range: -0.7 (anomalous) to 0.2 (normal)
            # Normalize to 0→1 where 1 = most anomalous
            normalized = np.clip((raw_score * -1 + 0.7) / 0.9, 0.0, 1.0)
            return float(normalized)

        except Exception as e:
            print(f"[AI] Scoring error: {e}")
            return 0.0


def _score_to_severity(score: float) -> str:
    if score >= THRESHOLDS["CRITICAL"]: return "CRITICAL"
    if score >= THRESHOLDS["HIGH"]:     return "HIGH"
    if score >= THRESHOLDS["MEDIUM"]:   return "MEDIUM"
    if score >= THRESHOLDS["LOW"]:      return "LOW"
    return "NORMAL"


def _score_to_confidence(score: float) -> float:
    """Convert anomaly score to human-readable confidence %"""
    return round(score * 100, 1)


# ─────────────────────────────────────────
#  MAIN DETECTION PIPELINE
# ─────────────────────────────────────────
def analyze_packet(packet: dict) -> dict:
    """
    Full pipeline: extract → store → score → classify.

    Returns detection result dict. Called for every captured packet.
    """
    global _packet_count, latest_ai_result

    features = extract_features(packet)
    if features is None:
        return latest_ai_result

    _packet_count += 1

    # Store for training
    with _lock:
        _feature_history.append(features.copy())

    # Train once we have enough data
    if _packet_count == WARMUP_PACKETS:
        print(f"[AI] Warmup complete — training initial model...")
        thread = threading.Thread(target=_train_model, daemon=True)
        thread.start()
    elif _packet_count > WARMUP_PACKETS:
        _maybe_retrain()

    # Score the packet
    with _lock:
        trained = _trained

    if not trained:
        result = {
            "anomaly_score":  0.0,
            "confidence":     0.0,
            "severity":       "NORMAL",
            "status":         f"WARMING UP ({_packet_count}/{WARMUP_PACKETS})",
            "packets_seen":   _packet_count,
            "model_trained":  False,
            "last_detection": "—",
        }
    else:
        score    = _compute_anomaly_score(features)
        severity = _score_to_severity(score)
        conf     = _score_to_confidence(score)

        result = {
            "anomaly_score":  round(score, 4),
            "confidence":     conf,
            "severity":       severity,
            "status":         "ANOMALY DETECTED" if severity != "NORMAL" else "NORMAL",
            "packets_seen":   _packet_count,
            "model_trained":  True,
            "last_detection": packet.get("time", "—"),
        }

    latest_ai_result = result
    return result


def get_ai_status() -> dict:
    """Return the latest AI detection result for dashboard polling."""
    return {**latest_ai_result, "packets_seen": _packet_count, "model_trained": _trained}


def get_feature_importance() -> dict:
    """Return feature names + current window stats for dashboard."""
    with _lock:
        return {
            "features": [
                "Protocol Type",
                "Packet Size",
                "Suspicious Port",
                "Src IP Frequency",
                "Unique Ports/IP",
                "Port Popularity",
                "Inter-Arrival Time",
                "Burst Rate",
                "Special Destination",
            ],
            "sample_count": len(_feature_history),
            "trained":      _trained,
            "model_type":   "Isolation Forest",
            "contamination": "8%",
        }