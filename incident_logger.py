import json
import os
import uuid
from datetime import datetime

LOG_FILE = "cyber_incidents.json"

class IncidentLogger:
    def __init__(self):
        self.incidents = []
        self._load()

    def _load(self):
        if os.path.exists(LOG_FILE):
            try:
                with open(LOG_FILE, "r") as f:
                    self.incidents = json.load(f)
            except Exception as e:
                print(f"[IncidentLogger] Error loading logs: {e}")
                self.incidents = []

    def _save(self):
        try:
            with open(LOG_FILE, "w") as f:
                json.dump(self.incidents, f, indent=2)
        except Exception as e:
            print(f"[IncidentLogger] Error saving logs: {e}")

    def log_incident(self, threat_data: dict) -> dict:
        """
        Convert threat data into a persistent incident record.
        """
        # Ensure we have an ID
        incident_id = threat_data.get("id") or str(uuid.uuid4())
        
        # We need intelligent mapping from response_engine to ensure the DB matches the modal exactly
        exp = threat_data.get("explanation", {})
        t_type = threat_data.get("type", "Unknown")
        category = exp.get("category_label", "Unknown")
        indicators = exp.get("indicators", [])
        mitre_tactic = exp.get("mitre_tactic", "—")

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

        incident = {
            "id": incident_id,
            "timestamp": threat_data.get("time", datetime.now().strftime("%H:%M:%S")),
            "date": datetime.now().strftime("%Y-%m-%d"),
            "src_ip": threat_data.get("src_ip", "unknown"),
            "dst_ip": threat_data.get("dst_ip", "10.108.44.168"), # default host IP
            "type": t_type,
            "category": category,
            "severity": threat_data.get("severity", "UNKNOWN"),
            "source": threat_data.get("source", "RULE"),
            "anomaly_score": threat_data.get("anomaly_score", 0.0),
            "confidence": threat_data.get("confidence", 0.0),
            "details": threat_data.get("details", "—"),
            "reason": exp.get("reason", threat_data.get("details", "—")),
            "indicators": indicators,
            "mitre_tactic": mitre_tactic,
            "packet_info": exp.get("packet_info", {}),
            "status": "ACTIVE",
            "action_taken": "None",
            "count": threat_data.get("count", 1)
        }

        # Avoid duplicates based on ID or signature (type + src_ip within a minute)
        # For simplicity, we just check the exact ID
        for inc in self.incidents:
            if inc["id"] == incident_id:
                return inc

        self.incidents.insert(0, incident) # newest first
        # Keep only the latest 1000 incidents
        if len(self.incidents) > 1000:
            self.incidents = self.incidents[:1000]
            
        self._save()
        return incident

    def update_incident_status(self, src_ip: str, status: str, action_taken: str):
        """
        Update status for all active incidents originating from a specific IP.
        """
        updated = False
        for inc in self.incidents:
            if inc["src_ip"] == src_ip and inc["status"] == "ACTIVE":
                inc["status"] = status
                inc["action_taken"] = action_taken
                updated = True
                
                
        if updated:
            self._save()
            
    def update_incident_data(self, incident_id: str, count: int, new_time: str, new_severity: str):
        """
        Update the count, timestamp, and severity of an existing incident without duplicating.
        """
        updated = False
        for inc in self.incidents:
            if inc.get("id") == incident_id:
                inc["count"] = count
                inc["timestamp"] = new_time
                inc["severity"] = new_severity
                updated = True
                break
        if updated:
            self._save()

    def update_incident_by_key(self, key: str, status: str, action_taken: str):
        """
        Update a specific incident by its frontend key if available.
        For Ignore alerts which might send a composite key.
        """
        # Usually keys are like 'inv-192.168.1.1-12345'
        # We can just match the IP
        ip = "unknown"
        if "inv-" in key:
            parts = key.split("-")
            if len(parts) > 1:
                ip = parts[1]
                
        if ip != "unknown":
            self.update_incident_status(ip, status, action_taken)

    def get_all_incidents(self):
        return self.incidents

# Global instance
logger = IncidentLogger()
