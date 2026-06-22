import time
import random
from datetime import datetime

from sniffer import packet_log
from detector import analyze_packet
from ai_detector import get_ai_status

def _inject_packet(src_ip, dst_ip, protocol, port, size):
    """
    Injects a packet into the live sniffer feed AND pushes it through
    the normal detector event pipeline to ensure all dashboards update.
    """
    pkt = {
        "time": datetime.now().strftime("%H:%M:%S"),
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "protocol": protocol,
        "size": size,
        "port": port
    }
    
    # Push to live feed so it appears on dashboard
    packet_log.append(pkt)
    if len(packet_log) > 100:
        packet_log.pop(0)
        
    # Push directly through the normal event pipeline
    analyze_packet(pkt)


def _ensure_ai_trained():
    """Pump 150 normal packets through the pipeline to warm up the AI."""
    status = get_ai_status()
    if status.get("model_trained"):
        return
        
    print("[Simulator] Pumping 150 normal packets to train AI model...")
    for _ in range(150):
        _inject_packet(
            src_ip=f"192.168.1.{random.randint(10, 100)}",
            dst_ip="10.0.0.5",
            protocol=random.choice(["TCP", "UDP"]),
            port=random.randint(10000, 60000),
            size=random.randint(40, 1500)
        )
    # Give the background training thread a moment to complete
    time.sleep(1.5)


def run_simulation(threat_type: str):
    """
    Runs a specific threat simulation by injecting dynamic anomalous packets
    that trigger the natural event pipelines in CyberSentinel.
    """
    ip = f"{random.randint(11,254)}.{random.randint(1,254)}.{random.randint(1,254)}.{random.randint(1,254)}"
    
    if threat_type == "PORT SCAN":
        # Simulate connecting to multiple sequential ports rapidly
        for i in range(12):
            _inject_packet(ip, "10.0.0.5", "TCP", 20 + i, 64)
            
    elif threat_type == "SYN FLOOD":
        # Simulate a burst of TCP packets to the same port
        for _ in range(100):
            _inject_packet(ip, "10.0.0.5", "TCP", 80, 40)
            
    elif threat_type == "MALICIOUS IP DETECTION":
        # Simulate traffic from a known bad IP
        _inject_packet("0.0.0.0", "10.0.0.5", "TCP", 443, 512)
        
    elif threat_type == "SUSPICIOUS BURST TRAFFIC":
        # Simulate high frequency traffic
        for _ in range(60):
            _inject_packet(ip, "10.0.0.5", "UDP", 53, 512)
            
    elif threat_type == "AI ANOMALY":
        # Ensure AI is active, then inject a highly anomalous outlier
        _ensure_ai_trained()
        for _ in range(5):
            _inject_packet(ip, "255.255.255.255", "OTHER", 31337, 9999)
            
    return {"success": True, "type": threat_type, "simulated_ip": ip}
