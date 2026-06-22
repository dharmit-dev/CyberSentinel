<div align="center">
  <h1>🛡️ CyberSentinel</h1>
  <p><b>AI-Powered Cybersecurity Monitoring & Threat Detection Platform</b></p>
</div>

## 📖 Project Overview
CyberSentinel is a professional-grade, local SOC (Security Operations Center) platform designed for real-time network monitoring and threat intelligence. It bridges the gap between traditional rule-based networking heuristics and modern AI-driven anomaly detection. Built entirely in Python with a sleek, premium web dashboard, CyberSentinel allows you to actively monitor network interfaces, intelligently identify malicious behaviors, seamlessly respond to threats, and safely maintain an audit trail—all with high-end, responsive UI interactions.

## ✨ Core Features
- **Live Packet Capture**: High-performance network sniffing utilizing Scapy.
- **Rule-Based Detection**: Traditional heuristic matching for known attack vectors (e.g., SYN Floods, Port Scans, Malicious IPs).
- **AI Anomaly Detection (Isolation Forest)**: ML-driven baseline monitoring capable of flagging zero-day behavioral anomalies and irregular traffic bursts.
- **Explainable Threat Analysis**: MITRE ATT&CK mappings and contextual reasonings provided for every flagged incident.
- **AI Summaries**: Natural language network security health checks powered by Groq AI.
- **Threat Simulation**: Built-in interactive simulator to safely test attacks and calibrate response strategies.
- **Mitigation Actions**: Live OS-level IP blocking, whitelisting, and alert suppression capabilities.
- **Investigation Modal**: Deep-dive forensics views dynamically populated with real-time payload info.
- **Threat History / Audit Trail**: Persistent, deduplicated incident tracking and state management.
- **Alert Deduplication / Cooldown**: Intelligent noise reduction that groups identical incoming alerts and scales severity dynamically.
- **CSV / JSON Export**: Automated, single-click SOC reporting pipelines.
- **Premium Dashboard UI**: Dark-mode, neon-accented frontend powered by Flask and real-time Socket.IO bridging.

---

## 🛠️ Tech Stack
- **Backend Core**: Python, Flask, Flask-SocketIO
- **Networking**: Scapy
- **Frontend UI**: HTML5, Vanilla CSS, JavaScript (Dynamic DOM)
- **AI / Machine Learning**: Scikit-Learn (Isolation Forest), Groq AI API
- **Data Persistence**: Local JSON persistence layers

---

## 🏗️ Architecture Diagram
The following system flow demonstrates how CyberSentinel captures, analyzes, and responds to network traffic in real-time.

```mermaid
graph TD
    %% Define Nodes
    A[Network Interface] -->|Raw Packets| B(sniffer.py)
    B -->|Parsed Packets| C(detector.py)
    
    %% Simulation Entry
    S[simulator.py] -->|Simulated Attacks| C
    
    subgraph Analysis Pipeline
        C -->|Rule Check| R[Rule Engine]
        C -->|Feature Extraction| D(ai_detector.py)
        D -->|Anomaly Score| I[Isolation Forest]
    end
    
    %% Explainability
    R -->|Threat Trigger| E(threat_explainer.py)
    I -->|Anomaly Trigger| E
    E -->|MITRE Mapping| F(ai_explainer.py / Groq AI)
    
    %% Persistence & Action
    F -->|Threat Payload| G(incident_logger.py)
    G -->|Persist JSON| DB[(cyber_incidents.json)]
    F -->|Emit Threat| H(app.py / Flask-SocketIO)
    
    %% Dashboard
    H -.->|WebSockets| UI[Premium Dashboard Frontend]
    
    %% Mitigation Loop
    UI -->|Block/Ignore| J(response_engine.py)
    J -->|OS Firewall Update| FW[System Firewall]
    J -->|Status Update| G
```

### Viva-Friendly System Flow
1. **Packet Ingestion (`sniffer.py`)**: Continuously monitors the local network adapter, parsing raw packets into an internal structured format.
2. **Analysis Routing (`detector.py`)**: Routes the traffic through two primary detection engines concurrently. Traditional rule-based heuristics search for hardcoded malicious signatures while passing statistical metadata into the AI engine.
3. **Behavioral AI (`ai_detector.py`)**: Utilizes an unsupervised `Isolation Forest` model to detect statistical deviations from regular baseline network traffic.
4. **Contextual Enrichment (`threat_explainer.py` & `ai_explainer.py`)**: When an anomaly or rule is triggered, the system automatically correlates the data to known MITRE ATT&CK tactics and optionally utilizes Groq AI to generate a human-readable threat summary.
5. **Persistence & Deduplication (`incident_logger.py`)**: The incident is intelligently deduplicated (to prevent alert fatigue) and logged into a persistent local JSON database, maintaining historical states.
6. **Real-time Broadcast (`app.py`)**: The final threat payload is asynchronously pushed to the frontend via Socket.IO, instantaneously updating graphs and feeds without requiring page reloads.
7. **Mitigation Execution (`response_engine.py`)**: When a user clicks "Block IP" from the interactive dashboard, the response engine executes an OS-level firewall rule to neutralize the threat and updates the incident audit trail.

---

## 📁 Folder Structure
```text
CyberSentinel/
├── app.py                     # Main Flask Application & Socket.IO server
├── sniffer.py                 # Live Scapy packet capture engine
├── detector.py                # Core detection pipeline & rule heuristics
├── ai_detector.py             # Isolation Forest anomaly detection
├── threat_explainer.py        # Threat mapping and metadata enrichment
├── ai_explainer.py            # Groq AI-powered threat summarization
├── response_engine.py         # OS-level firewall manipulation
├── incident_logger.py         # Persistent JSON audit trail & dedup logic
├── simulator.py               # Threat simulation testing utility
├── .env                       # API keys and environment variables
├── cyber_incidents.json       # Persistent SOC incident database
├── cybersentinel_response.log # Persistent action log
├── static/
│   └── ...                    # Icons, logos, static assets
└── templates/
    └── index.html             # The premium interactive SOC dashboard
```

---

## 🚀 Installation Guide

**1. Clone the Repository & Navigate to Directory**
```bash
git clone https://github.com/yourusername/CyberSentinel.git
cd CyberSentinel
```

**2. Initialize Virtual Environment**
```bash
python -m venv venv
# On Windows:
venv\Scripts\activate
# On macOS/Linux:
source venv/bin/activate
```

**3. Install Dependencies**
Ensure you have `scapy`, `flask`, `flask-socketio`, `scikit-learn`, `groq`, and other dependencies installed.
*(Note: A complete `requirements.txt` is recommended for future distributions)*
```bash
pip install flask flask-socketio scapy scikit-learn groq
```

**4. Configure Environment Variables**
Create a `.env` file in the root directory and add your Groq API key:
```env
GROQ_API_KEY=your_api_key_here
```

**5. Run the Application**
Start the main Flask server.
```bash
python app.py
```
*Note: Due to raw socket permissions required by Scapy, you may need to run this command with Administrator/Root privileges.*

---

## 🎮 Usage Guide & Simulations
1. **Access Dashboard**: Open your web browser and navigate to `http://127.0.0.1:5000/`.
2. **Review Real-Time Feed**: Packets will immediately begin populating the live timeline.
3. **Trigger Threat Simulation**: 
   To see CyberSentinel in action without waiting for a real attack, run the built-in simulator from a separate terminal instance (while the main app is running):
   ```bash
   # From the project root with the venv activated:
   python -c "from simulator import run_simulation; run_simulation('SYN FLOOD')"
   python -c "from simulator import run_simulation; run_simulation('PORT SCAN')"
   python -c "from simulator import run_simulation; run_simulation('AI ANOMALY')"
   ```
4. **Respond**: Use the interactive investigation modal to block the simulated IPs, then visit the **Threats** tab to export your newly created SOC audit report.

---

## 📸 Screenshots
*(Add high-resolution screenshots of the dashboard here)*

- **Dashboard Overview**: `![Dashboard Overview](link_to_image)`
- **Threat Investigation Modal**: `![Investigation Modal](link_to_image)`
- **SOC Audit Trail**: `![Audit Trail](link_to_image)`

---

## 🔮 Future Enhancements
- **Real IDS Integration**: Replacing simple heuristic rules with an established engine like Snort or Suricata.
- **SIEM Integration**: Forwarding standardized CEF/Syslog logs to external SIEM platforms (e.g., Splunk, Elastic).
- **Threat Intel APIs**: Live IP reputation lookups against VirusTotal, AbuseIPDB, or OTX.
- **Authentication**: Implementing RBAC (Role-Based Access Control) for secure dashboard access.
- **Multi-User SOC**: Allowing distributed teams to handle and collaborate on investigations simultaneously.

---

## 📝 License / Author
Developed by **Dharmaraj** as a premium cybersecurity and machine learning showcase.
