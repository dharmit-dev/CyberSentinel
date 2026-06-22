<div align="center">

<!-- HERO BANNER -->
<img src="static/logo.svg" alt="CyberSentinel Logo" width="120" />

# 🛡️ CyberSentinel

### AI-Powered Cybersecurity Monitoring & Threat Detection Platform

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://python.org)
[![Flask](https://img.shields.io/badge/Flask-2.x-000000?style=for-the-badge&logo=flask&logoColor=white)](https://flask.palletsprojects.com)
[![Scikit-Learn](https://img.shields.io/badge/Scikit--Learn-IsolationForest-F7931E?style=for-the-badge&logo=scikit-learn&logoColor=white)](https://scikit-learn.org)
[![Groq](https://img.shields.io/badge/Groq-LLaMA%203.1-6366F1?style=for-the-badge)](https://groq.com)
[![Socket.IO](https://img.shields.io/badge/Socket.IO-Real--Time-010101?style=for-the-badge&logo=socket.io)](https://socket.io)
[![License](https://img.shields.io/badge/License-MIT-22D3EE?style=for-the-badge)](LICENSE)

<br/>

> **A real-time, AI-driven Security Operations Center (SOC) platform** that captures live network traffic, detects anomalies using machine learning, explains threats in human-readable language, and provides actionable mitigation — all from a single premium dashboard.

<br/>

[Features](#-key-features) · [Architecture](#-architecture) · [Installation](#-installation) · [Usage](#-running-the-application) · [Simulation](#-threat-simulation-engine) · [Response](#-threat-investigation--response)

---

</div>

## 📌 Project Description

**CyberSentinel** is a full-stack cybersecurity monitoring platform built for real-world network threat detection. It combines **packet-level network analysis**, **unsupervised machine learning (Isolation Forest)**, and **large language model (LLM)-powered threat explanations** into a unified SOC-style command center.

Unlike conventional intrusion detection tools that only alert, CyberSentinel explains **why** a threat was flagged, maps it to **MITRE ATT&CK tactics**, and empowers the user to **respond immediately** — block, ignore, investigate, or whitelist — directly from the dashboard.

Built as a Computer Engineering major project by **Dharmit Monani**, this platform demonstrates end-to-end applied cybersecurity engineering across detection, explainability, response, and audit logging.

---

## ✨ Key Features

### 🔍 Detection Engine
| Feature | Description |
|---|---|
| **Live Packet Capture** | Real-time network traffic capture using Scapy |
| **Rule-Based Detection** | Port scan, SYN flood, suspicious port access, malicious IP |
| **AI Anomaly Detection** | Isolation Forest model trained on 9 network features |
| **Hybrid Pipeline** | Rule engine + AI model run in parallel for every packet |
| **Alert Deduplication** | Cooldown logic prevents repeated alerts for same event |

### 🧠 Intelligence & Explainability
| Feature | Description |
|---|---|
| **Explainable Threats** | Every alert includes human-readable reasoning |
| **8 Pattern Classifiers** | SYN Flood, Port Scan, Beaconing, Brute Force, Exfiltration, etc. |
| **MITRE ATT&CK Mapping** | Each threat mapped to a real ATT&CK tactic ID |
| **AI Confidence Score** | Anomaly score + confidence % per detection |
| **Groq AI Summaries** | LLaMA 3.1 generates real-time network health analysis |

### 🛡️ Threat Response
| Action | Behavior |
|---|---|
| **Block IP** | Applies Windows Firewall rule via `netsh advfirewall` |
| **Ignore Alert** | Acknowledges and fades the alert |
| **Whitelist IP** | Suppresses all future alerts from that IP |
| **Investigate** | Opens full investigation modal with evidence + timeline |

### 📊 Dashboard & UX
- Premium dark SOC-style UI with glassmorphism
- Live packet feed with animated row entries
- Animated radar sweep threat visualization
- Protocol distribution donut chart
- AI detection widget with warmup progress
- Toast notifications + browser desktop alerts
- Custom crosshair cursor with magnetic hover
- Animated particle network background

### 📁 Audit & History
- Persistent incident logging to `cyber_incidents.json`
- Response actions logged to `cybersentinel_response.log`
- Full incident timeline per threat
- JSON and CSV export capability

---

## 🖥️ Screenshots

> **Dashboard — Live Monitoring View**

```
┌──────────────────────────────────────────────────────────────────┐
│  🛡 CYBERSENTINEL          ● LIVE MONITORING        08:10:29 CS  │
├──────────────────────────────────────────────────────────────────┤
│  PACKETS: 1,247   THREATS: 3   HIGH SEV: 1   STATUS: SECURE     │
├──────────────────────────────────────────────────────────────────┤
│                                                                  │
│  [ Live Packet Feed ]           [ AI Security Analyst ]          │
│  08:10:12  192.168.51.8 →...    ✅ Network clean. No critical   │
│  08:10:11  150.129.246.x →...   threats detected.               │
│                                                                  │
│  [ Protocol Mix ]  [ Top IPs ]  [ Threat Intelligence Radar ]   │
│                                 [ 🚨 Threat Feed ]               │
│                                 [ System Health ]                │
└──────────────────────────────────────────────────────────────────┘
```

---

## 🏗️ Architecture

### System Architecture Diagram

```mermaid
graph TB
    subgraph CAPTURE["📡 Capture Layer"]
        A[Network Interface] -->|Raw Packets| B[Scapy Sniffer<br/>sniffer.py]
        B -->|Packet Dict| C[Packet Log Buffer<br/>Max 100 packets]
    end

    subgraph DETECTION["🔍 Detection Layer"]
        C -->|New Packets| D[Background Monitor<br/>app.py - 1s loop]
        D -->|Each Packet| E{Hybrid Detector<br/>detector.py}

        E -->|Rule Engine| F[Rule-Based Checks]
        F --> F1[Port Scan Detector]
        F --> F2[Suspicious Port]
        F --> F3[Malicious IP]

        E -->|AI Engine| G[AI Anomaly Detector<br/>ai_detector.py]
        G --> G1[Feature Extraction<br/>9 features]
        G1 --> G2[Isolation Forest<br/>Scikit-Learn]
        G2 --> G3[Anomaly Score<br/>0.0 → 1.0]
    end

    subgraph INTELLIGENCE["🧠 Intelligence Layer"]
        G3 -->|Score + Packet| H[Threat Explainer<br/>threat_explainer.py]
        H --> H1[Pattern Matching<br/>8 classifiers]
        H1 --> H2[MITRE ATT&CK<br/>Mapping]
        H2 --> H3[Human-Readable<br/>Explanation]

        H3 --> I[Groq AI Summary<br/>LLaMA 3.1]
        I --> I1[Network Health<br/>Analysis]
    end

    subgraph RESPONSE["🛡️ Response Layer"]
        H3 --> J[Response Engine<br/>response_engine.py]
        J --> J1[Block IP<br/>netsh firewall]
        J --> J2[Ignore Alert]
        J --> J3[Whitelist IP]
        J --> J4[Investigate<br/>Modal View]
    end

    subgraph PERSISTENCE["💾 Persistence Layer"]
        E --> K[Incident Logger<br/>incident_logger.py]
        J --> K
        K --> K1[(cyber_incidents.json)]
        J --> K2[(cybersentinel_response.log)]
    end

    subgraph DASHBOARD["📊 Dashboard Layer"]
        D -->|Socket.IO emit| L[Flask-SocketIO<br/>app.py]
        L -->|WebSocket push| M[Browser Dashboard<br/>index.html]
        M --> M1[Live Packet Feed]
        M --> M2[Threat Feed]
        M --> M3[AI Widget]
        M --> M4[Radar Visualization]
        M --> M5[Toast Alerts]
        M --> M6[Browser Notifications]
    end

    subgraph SIMULATION["🧪 Simulation Layer"]
        N[simulator.py] -->|Inject packets| C
        N -->|Trigger detection| E
    end
```

### System Workflow

```mermaid
sequenceDiagram
    participant NIC as Network Interface
    participant SNF as Scapy Sniffer
    participant MON as Background Monitor
    participant DET as Hybrid Detector
    participant AI  as AI Engine
    participant EXP as Explainer
    participant RSP as Response Engine
    participant LOG as Incident Logger
    participant DSH as Dashboard

    NIC->>SNF: Raw packet
    SNF->>MON: Packet dict (1s interval)
    MON->>DET: analyze_packet()
    DET->>DET: Rule checks (port scan / IP / port)
    DET->>AI: Feature extraction + scoring
    AI-->>DET: anomaly_score, severity
    DET->>EXP: explain() if severity != NORMAL
    EXP-->>DET: reason, indicators, MITRE tactic
    DET->>LOG: log_incident()
    LOG-->>LOG: Persist to JSON
    MON->>DSH: socketio.emit(packet_update)
    DSH-->>DSH: Update feed, chart, AI widget
    DSH->>RSP: User action (Block/Ignore/Investigate)
    RSP->>LOG: update_incident_status()
    RSP-->>DSH: response_update event
```

---

## 📂 Folder Structure

```
CyberSentinel/
│
├── 📄 app.py                  # Flask backend, Socket.IO server, API routes
├── 📄 sniffer.py              # Live packet capture using Scapy
├── 📄 detector.py             # Hybrid rule + AI detection engine
├── 📄 ai_detector.py          # Isolation Forest model, feature extraction
├── 📄 ai_explainer.py         # Groq LLaMA API integration
├── 📄 threat_explainer.py     # Pattern classifiers, MITRE mapping
├── 📄 response_engine.py      # Block / Ignore / Whitelist / Investigate
├── 📄 incident_logger.py      # Persistent incident history + export
├── 📄 simulator.py            # Threat simulation engine
├── 📄 .env                    # API keys (not committed to Git)
├── 📄 requirements.txt        # Python dependencies
│
├── 📁 templates/
│   └── 📄 index.html          # Full SOC dashboard (HTML + CSS + JS)
│
├── 📁 static/
│   ├── 🖼️  logo.svg            # Premium SVG brand logo
│   └── 🖼️  favicon.svg         # Browser tab favicon
│
├── 📁 venv/                   # Virtual environment (not committed)
│
└── 📄 README.md               # This file

─── Runtime Files (auto-generated, not source code) ───────────────
    cyber_incidents.json       # Persistent incident history
    cybersentinel_response.log # Audit log of all response actions
```

---

## ⚙️ Installation

### Prerequisites

- Python 3.10 or higher
- Windows OS (for firewall blocking feature)
- Administrator privileges (required for Scapy packet capture)
- A [Groq API key](https://console.groq.com) (free tier available)

### Step 1 — Clone the Repository

```bash
git clone https://github.com/your-username/CyberSentinel.git
cd CyberSentinel
```

### Step 2 — Create Virtual Environment

```bash
python -m venv venv
venv\Scripts\activate
```

### Step 3 — Install Dependencies

```bash
pip install flask flask-socketio scapy scikit-learn numpy groq python-dotenv
```

Or using requirements file:

```bash
pip install -r requirements.txt
```

### Step 4 — Configure Environment Variables

Create a `.env` file in the project root:

```env
GROQ_API_KEY=your_groq_api_key_here
```

Get your free API key at [console.groq.com](https://console.groq.com)

---

## 🔐 Environment Variables

| Variable | Description | Required |
|---|---|---|
| `GROQ_API_KEY` | Groq API key for LLaMA 3.1 AI summaries | ✅ Yes |

---

## 🚀 Running the Application

> ⚠️ **Important:** Must be run as **Administrator** for Scapy packet capture to work.

### Step 1 — Open CMD as Administrator

```
Start Menu → Search "CMD" → Right Click → "Run as Administrator"
```

### Step 2 — Navigate to Project

```bash
cd D:\Project\CyberSentinel
venv\Scripts\activate
```

### Step 3 — Start the Platform

```bash
python app.py
```

**Expected output:**

```
🛡️  Starting CyberSentinel...
✅ Sniffer started!
✅ AI Monitor started!
🌐 Dashboard: http://localhost:5000
────────────────────────────────────────
 * Running on http://0.0.0.0:5000
```

### Step 4 — Open Dashboard

```
http://localhost:5000
```

The platform is now live. Packet capture begins immediately. The AI model will train automatically after capturing 150 packets.

---

## 🧪 Threat Simulation Engine

CyberSentinel includes a built-in threat simulator accessible directly from the dashboard — no terminal commands required.

### How to Use

1. Open the dashboard at `http://localhost:5000`
2. Navigate to the **Simulate** section in the dashboard
3. Select a threat scenario from the available options
4. Click **Run Simulation** — threats appear in real time

### Available Scenarios

| Scenario | What It Simulates |
|---|---|
| 🔴 **Port Scan** | 12 sequential TCP connection attempts across different ports |
| 🟠 **SYN Flood** | 100 rapid TCP SYN packets to port 80 — DoS pattern |
| 🟡 **Malicious IP** | Traffic from a known bad IP address |
| 🟡 **Suspicious Burst** | 60 high-frequency UDP packets — DDoS indicator |
| 🔵 **AI Anomaly** | Outlier traffic that triggers Isolation Forest detection |

> The simulator injects packets directly into the detection pipeline, triggering rule checks, AI scoring, explainability, and dashboard alerts — identical to real threat behavior.

---

## 🔍 Threat Investigation & Response Workflow

When a threat is detected, the Threat Intelligence panel displays the alert with full context and action buttons.

### Response Actions

```
┌─────────────────────────────────────────────────────┐
│  ⚠ PORT SCAN DETECTED                    HIGH       │
│  Scanned 18 ports in 3 seconds                      │
│  📍 45.33.32.156 · 09:12:44                         │
│                                                     │
│  [ 🚫 Block IP ] [ ✓ Ignore ] [ 🔍 Investigate ]   │
│  [ ✓ Whitelist ]                                    │
│  [ ⬡ WHY FLAGGED? ]                                 │
└─────────────────────────────────────────────────────┘
```

### Why Flagged — Explainability Panel

Clicking **WHY FLAGGED?** expands a panel showing:

- **Threat Category** — e.g. Port Scanning / Reconnaissance
- **Evidence Indicators** — packets/sec, unique ports, burst count
- **Human-Readable Reason** — plain English explanation
- **MITRE ATT&CK Tactic** — e.g. T1046 — Network Service Scanning

### Investigation Modal

Clicking **Investigate** opens a full modal with:

- Source IP and severity
- AI anomaly score + confidence bar
- Packet details (protocol, port, size)
- Complete evidence indicators
- MITRE ATT&CK mapping
- Full action buttons (Block / Whitelist / Ignore)

### Block IP

> ⚠️ Use responsibly. Blocking applies a real Windows Firewall rule.

Clicking **Block IP** will:
1. Prompt for confirmation
2. Apply `netsh advfirewall` inbound + outbound DROP rule
3. Update threat status to **BLOCKED** in dashboard
4. Log action to audit trail

To unblock an IP, use the Investigate modal or Windows Firewall settings.

---

## 📋 Incident History & Audit Trail

All detected threats are automatically persisted to `cyber_incidents.json` with complete metadata:

| Field | Description |
|---|---|
| `id` | Unique incident ID (e.g. `INC-20260522-0001`) |
| `timestamp` | ISO format datetime |
| `type` | Threat type (Port Scan, SYN Flood, etc.) |
| `severity` | CRITICAL / HIGH / MEDIUM / LOW |
| `src_ip` | Source IP address |
| `anomaly_score` | AI score 0.0 → 1.0 |
| `confidence` | AI detection confidence % |
| `category` | Threat category label |
| `reason` | Human-readable explanation |
| `mitre_tactic` | MITRE ATT&CK tactic ID |
| `action` | Response taken (BLOCKED / IGNORED / etc.) |
| `status` | Current status (ACTIVE / RESOLVED / etc.) |
| `timeline` | Ordered list of all actions taken |

Response actions are additionally logged to `cybersentinel_response.log` for auditing.

> Both files are generated automatically at runtime and are not part of the source code.

---

## 📤 Export Features

Incident history can be exported via the API:

| Endpoint | Format | Description |
|---|---|---|
| `GET /api/export/json` | JSON | Full incident history |
| `GET /api/export/csv` | CSV | Spreadsheet-compatible export |

Both exports support query parameters for filtering by severity, status, IP, or threat type.

---

## 🛠️ Tech Stack

| Layer | Technology | Purpose |
|---|---|---|
| **Backend** | Python 3.10+ | Core runtime |
| **Web Framework** | Flask | REST API + HTML serving |
| **Real-Time** | Flask-SocketIO | WebSocket push to dashboard |
| **Packet Capture** | Scapy | Live network traffic sniffing |
| **Machine Learning** | Scikit-Learn | Isolation Forest anomaly detection |
| **Numerical** | NumPy | Feature vector computation |
| **AI Summaries** | Groq API (LLaMA 3.1) | Natural language threat analysis |
| **Frontend** | HTML + CSS + JavaScript | SOC dashboard |
| **Persistence** | JSON | Incident history storage |
| **Firewall** | Windows netsh | IP blocking enforcement |

---

## 🤖 AI Model Details

### Isolation Forest

- **Algorithm:** Isolation Forest (unsupervised anomaly detection)
- **Library:** `sklearn.ensemble.IsolationForest`
- **Contamination:** 8% (expects ~8% anomalous traffic)
- **Estimators:** 120 trees
- **Warmup:** 150 packets required before model activates
- **Retraining:** Every 5 minutes on accumulated traffic data

### Feature Set (9 features per packet)

| # | Feature | Description |
|---|---|---|
| 1 | Protocol Type | TCP=0, UDP=1, ICMP=2, OTHER=3 |
| 2 | Packet Size | Raw byte size |
| 3 | Suspicious Port Flag | 1 if port in known-bad list |
| 4 | Src IP Frequency | Packets/second in 60s window |
| 5 | Unique Ports/IP | Distinct ports accessed by source |
| 6 | Port Popularity | Global hit count for destination port |
| 7 | Inter-Arrival Time | Seconds since last packet from this IP |
| 8 | Burst Rate | Packets in last 3 seconds |
| 9 | Special Destination | Multicast/broadcast destination flag |

---

## 🗺️ MITRE ATT&CK Coverage

| Detection | MITRE Tactic | ID |
|---|---|---|
| SYN Flood | Endpoint Denial of Service | T1499 |
| Port Scanning | Network Service Scanning | T1046 |
| Burst Traffic | Network Denial of Service | T1498 |
| Reconnaissance | Active Scanning | T1595 |
| Protocol Abuse | Non-Standard Port | T1095 |
| C2 Beaconing | Application Layer Protocol | T1071 |
| Brute Force | Brute Force | T1110 |
| Data Exfiltration | Exfiltration Over Alt Protocol | T1048 |
| DNS Tunneling | DNS Tunneling | T1071.004 |

---

## 🔮 Future Enhancements

- [ ] **GeoIP Threat Map** — world map showing attack origins
- [ ] **Email / Telegram Alerts** — push notifications on critical threats
- [ ] **Multi-Interface Support** — monitor multiple network adapters
- [ ] **Deep Packet Inspection** — payload-level analysis
- [ ] **Threat Intelligence Feed** — integrate with AbuseIPDB / Shodan
- [ ] **User Authentication** — login system for multi-user SOC
- [ ] **Historical Analytics** — charts and trends over time
- [ ] **Linux iptables Support** — cross-platform IP blocking
- [ ] **Docker Deployment** — containerized setup
- [ ] **REST API Documentation** — Swagger/OpenAPI spec

---

## ⚠️ Disclaimer

CyberSentinel is developed strictly for **educational and research purposes**.

- Monitor only networks you **own or have explicit permission** to monitor
- The **Block IP** feature modifies real Windows Firewall rules — use responsibly
- Do not deploy on production infrastructure without proper authorization
- The author is not responsible for misuse of this tool

Responsible use of cybersecurity tools is both a legal and ethical obligation.

---

## 📄 License

This project is licensed under the **MIT License** — see the [LICENSE](LICENSE) file for details.

---

## 👤 Author

<div align="center">

**Dharmit Monani**
Computer Engineering Student

[![GitHub](https://img.shields.io/badge/GitHub-@dharmit--monani-181717?style=for-the-badge&logo=github)](https://github.com/your-username)

*Built with ☕ and a passion for cybersecurity*

---

<sub>⭐ If you found this project useful, please consider starring the repository!</sub>

</div>