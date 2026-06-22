from scapy.all import sniff, IP, TCP, UDP, ICMP
from datetime import datetime
import threading

# Store captured packets
packet_log = []
is_running = False

def process_packet(packet):
    """Process each captured packet"""
    if IP in packet:
        packet_data = {
            "time": datetime.now().strftime("%H:%M:%S"),
            "src_ip": packet[IP].src,
            "dst_ip": packet[IP].dst,
            "protocol": get_protocol(packet),
            "size": len(packet),
            "port": get_port(packet)
        }
        packet_log.append(packet_data)

        # Keep only last 100 packets (memory safe)
        if len(packet_log) > 100:
            packet_log.pop(0)

        print(f"[{packet_data['time']}] {packet_data['src_ip']} → {packet_data['dst_ip']} | {packet_data['protocol']} | {packet_data['size']} bytes")

def get_protocol(packet):
    """Identify packet protocol"""
    if TCP in packet:
        return "TCP"
    elif UDP in packet:
        return "UDP"
    elif ICMP in packet:
        return "ICMP"
    else:
        return "OTHER"

def get_port(packet):
    """Extract destination port"""
    if TCP in packet:
        return packet[TCP].dport
    elif UDP in packet:
        return packet[UDP].dport
    return 0

def start_sniffing():
    """Start capturing packets"""
    global is_running
    is_running = True
    print("🚀 CyberSentinel is watching your network...")
    sniff(prn=process_packet, store=False, stop_filter=lambda x: not is_running)

def stop_sniffing():
    """Stop capturing packets"""
    global is_running
    is_running = False
    print("🛑 Sniffing stopped.")

def get_packets():
    """Return all captured packets"""
    return packet_log

# Test karne ke liye
if __name__ == "__main__":
    start_sniffing()