from flask import Flask, render_template, jsonify, request
from flask_socketio import SocketIO
import threading
import time

from sniffer import start_sniffing, get_packets
from detector import analyze_packet, get_threats, get_stats
from ai_detector import get_ai_status, get_feature_importance
from ai_explainer import explain_threat, get_ai_summary
from response_engine import (
    block_ip, unblock_ip, ignore_alert, whitelist_ip,
    investigate_threat, get_blocked_ips, get_response_log, get_whitelist,
)
from simulator import run_simulation
from incident_logger import logger as incident_logger
import csv
import io
from flask import Response

app = Flask(__name__)
app.config['SECRET_KEY'] = 'cybersentinel2024'
socketio = SocketIO(app, cors_allowed_origins="*")


# ─────────────────────────────────────────
#  ROUTES
# ─────────────────────────────────────────

@app.route('/')
def index():
    return render_template('index.html')


@app.route('/api/packets')
def api_packets():
    return jsonify(get_packets())


@app.route('/api/threats')
def api_threats():
    return jsonify(get_threats())


@app.route('/api/stats')
def api_stats():
    return jsonify(get_stats())


@app.route('/api/ai/status')
def api_ai_status():
    """Real-time AI model status + latest detection result."""
    return jsonify(get_ai_status())


@app.route('/api/ai/features')
def api_ai_features():
    """Feature info + model metadata."""
    return jsonify(get_feature_importance())


@app.route('/api/threats/explained')
def api_threats_explained():
    """Return threats with full explanation objects."""
    return jsonify(get_threats())


# ─────────────────────────────────────────
#  RESPONSE ENDPOINTS
# ─────────────────────────────────────────

@app.route('/api/response/block', methods=['POST'])
def api_block_ip():
    """Block a source IP via OS firewall."""
    data   = request.get_json(force=True)
    ip     = data.get('ip', '').strip()
    reason = data.get('reason', 'Blocked via CyberSentinel dashboard')
    if not ip:
        return jsonify({"success": False, "message": "No IP provided"}), 400
    result = block_ip(ip, reason)
    # Broadcast updated blocked list to all dashboard clients
    socketio.emit('response_update', {
        'action':      'BLOCK_IP',
        'ip':          ip,
        'blocked_ips': get_blocked_ips(),
    })
    return jsonify(result)


@app.route('/api/response/unblock', methods=['POST'])
def api_unblock_ip():
    """Remove firewall block for an IP."""
    data = request.get_json(force=True)
    ip   = data.get('ip', '').strip()
    if not ip:
        return jsonify({"success": False, "message": "No IP provided"}), 400
    result = unblock_ip(ip)
    socketio.emit('response_update', {
        'action':      'UNBLOCK_IP',
        'ip':          ip,
        'blocked_ips': get_blocked_ips(),
    })
    return jsonify(result)


@app.route('/api/response/ignore', methods=['POST'])
def api_ignore_alert():
    """Acknowledge and ignore a threat alert."""
    data   = request.get_json(force=True)
    key    = data.get('key', '')
    threat = data.get('threat', {})
    result = ignore_alert(key, threat)
    return jsonify(result)


@app.route('/api/response/whitelist', methods=['POST'])
def api_whitelist_ip():
    """Whitelist an IP — suppress future alerts."""
    data   = request.get_json(force=True)
    ip     = data.get('ip', '').strip()
    reason = data.get('reason', 'User whitelisted')
    if not ip:
        return jsonify({"success": False, "message": "No IP provided"}), 400
    result = whitelist_ip(ip, reason)
    socketio.emit('response_update', {
        'action':    'WHITELIST_IP',
        'ip':        ip,
        'whitelist': get_whitelist(),
    })
    return jsonify(result)


@app.route('/api/response/investigate', methods=['POST'])
def api_investigate():
    """Return full investigation report for a threat."""
    threat = request.get_json(force=True)
    report = investigate_threat(threat)
    return jsonify(report)


@app.route('/api/response/blocked')
def api_blocked_ips():
    """List all currently blocked IPs."""
    return jsonify(get_blocked_ips())


@app.route('/api/response/log')
def api_response_log():
    """Return action history log."""
    return jsonify(get_response_log())


@app.route('/api/response/whitelist', methods=['GET'])
def api_get_whitelist():
    return jsonify(get_whitelist())

# ─────────────────────────────────────────
#  INCIDENT HISTORY ENDPOINTS
# ─────────────────────────────────────────

@app.route('/api/incidents', methods=['GET'])
def api_incidents():
    """Fetch all historical incidents."""
    return jsonify(incident_logger.get_all_incidents())

@app.route('/api/incidents/export/json', methods=['GET'])
def api_incidents_export_json():
    import json
    data = json.dumps(incident_logger.get_all_incidents(), indent=2)
    return Response(
        data,
        mimetype="application/json",
        headers={"Content-disposition": "attachment; filename=cybersentinel_incidents.json"}
    )

@app.route('/api/incidents/export/csv', methods=['GET'])
def api_incidents_export_csv():
    incidents = incident_logger.get_all_incidents()
    output = io.StringIO()
    if incidents:
        writer = csv.DictWriter(output, fieldnames=incidents[0].keys())
        writer.writeheader()
        writer.writerows(incidents)
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-disposition": "attachment; filename=cybersentinel_incidents.csv"}
    )


@app.route('/api/summary')
def api_summary():
    """Groq AI text summary of current network state."""
    try:
        explanation = get_ai_summary(get_threats(), get_stats())
        return jsonify({"summary": explanation})
    except Exception as e:
        print(f"AI Summary Error: {e}")
        return jsonify({"summary": "⚠️ AI analysis unavailable"})


@app.route('/api/explain/<int:threat_index>')
def api_explain(threat_index):
    """Groq AI explanation for a specific threat."""
    threats = get_threats()
    if threat_index < len(threats):
        try:
            explanation = explain_threat(threats[threat_index])
            return jsonify({"explanation": explanation})
        except Exception as e:
            return jsonify({"explanation": f"⚠️ Error: {str(e)}"})
    return jsonify({"explanation": "Threat not found"})


@app.route('/api/simulate', methods=['POST'])
def api_simulate():
    """Trigger a built-in threat simulation for demo/testing."""
    data = request.get_json(force=True)
    threat_type = data.get('type')
    if not threat_type:
        return jsonify({"success": False, "message": "No threat type provided"}), 400
    try:
        result = run_simulation(threat_type)
        return jsonify(result)
    except Exception as e:
        print(f"Simulation Error: {e}")
        return jsonify({"success": False, "message": str(e)}), 500


# ─────────────────────────────────────────
#  BACKGROUND MONITOR
# ─────────────────────────────────────────
def background_monitor():
    """
    Runs every second.
    CRITICAL: emit always happens even if AI analysis fails.
    AI errors must NEVER block packet delivery to dashboard.
    """
    processed_count = 0

    while True:
        try:
            packets = get_packets()

            # ── Step 1: advance pointer FIRST (never re-process old packets)
            new_packets = packets[processed_count:] if processed_count < len(packets) else []
            processed_count = len(packets)   # update BEFORE AI — always

            # ── Step 2: AI analysis (isolated — errors don't break emit)
            for pkt in new_packets:
                try:
                    analyze_packet(pkt)
                except Exception as ai_err:
                    print(f"[Monitor] AI analysis error (non-fatal): {ai_err}")

            # ── Step 3: get AI status safely
            try:
                ai_status = get_ai_status()
            except Exception:
                ai_status = {
                    "anomaly_score": 0.0, "confidence": 0.0,
                    "severity": "NORMAL", "status": "WARMING UP",
                    "packets_seen": processed_count, "model_trained": False,
                    "last_detection": "—",
                }

            # ── Step 4: ALWAYS emit to dashboard
            socketio.emit('packet_update', {
                'packets':   packets[-10:],
                'threats':   get_threats()[-5:],
                'stats':     get_stats(),
                'ai_status': ai_status,
            })

        except Exception as e:
            print(f"[Monitor] Critical error: {e}")
            import traceback; traceback.print_exc()

        time.sleep(1)


# ─────────────────────────────────────────
#  STARTUP
# ─────────────────────────────────────────
if __name__ == '__main__':
    print("🛡️  Starting CyberSentinel...")

    # Start packet sniffer
    sniffer_thread = threading.Thread(target=start_sniffing, daemon=True)
    sniffer_thread.start()
    print("✅ Sniffer started!")

    # Start AI + rule detection monitor
    monitor_thread = threading.Thread(target=background_monitor, daemon=True)
    monitor_thread.start()
    print("✅ AI Monitor started!")

    print("🌐 Dashboard: http://localhost:5000")
    print("─" * 45)

    socketio.run(app, debug=False, host='0.0.0.0', port=5000,
                 allow_unsafe_werkzeug=True)