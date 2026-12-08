from flask import Flask, render_template, request, jsonify, send_file
from threat_detector import ThreatDetector
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas
import random, datetime, io, hashlib

app = Flask(__name__)
detector = ThreatDetector()
THREATS = []

# Mock IP Reputation Database - Real project me AbuseIPDB / VirusTotal API lagta hai
IP_DB = {
    "103.45.67.89": {"country": "Russia", "isp": "Rostelecom", "reports": 342, "score": 98, "status": "Malicious"},
    "45.155.204.11": {"country": "Netherlands", "isp": " bulletproof Host", "reports": 187, "score": 92, "status": "Malicious"},
    "185.220.101.4": {"country": "Germany", "isp": "Tor Exit Node", "reports": 512, "score": 95, "status": "Tor Node"},
    "192.168.1.10": {"country": "Local Network", "isp": "Private", "reports": 0, "score": 5, "status": "Safe"},
}

@app.route('/')
def home():
    return render_template('index.html')

@app.route('/api/analyze', methods=['POST'])
def analyze():
    data = request.json
    log_text = data.get('log', '')
    result = detector.analyze(log_text)
    result['time'] = datetime.datetime.now().strftime("%H:%M:%S")
    THREATS.append(result)
    return jsonify(result)

@app.route('/api/ip-check', methods=['POST'])
def ip_check():
    ip = request.json.get('ip', '').strip()
    info = IP_DB.get(ip)
    if not info:
        # Unknown IP - Generate deterministic pseudo reputation from hash
        h = int(hashlib.md5(ip.encode()).hexdigest()[:4], 16) % 100
        info = {
            "country": random.choice(["USA", "China", "Brazil", "Nigeria", "Ukraine"]),
            "isp": "Unknown ISP",
            "reports": h * 2,
            "score": h,
            "status": "Suspicious" if h > 60 else "Low Risk" if h > 30 else "Safe"
        }
    return jsonify({"ip": ip, **info})

@app.route('/api/feed')
def feed():
    ips = list(IP_DB.keys()) + ["103.27.18.5", "45.148.10.23"]
    types = ["Brute Force", "SQL Injection", "Port Scan", "Malware C2", "Phishing", "DDoS"]
    severities = ["Critical", "High", "Medium", "Low"]
    new_threat = {
        'ip': random.choice(ips),
        'type': random.choice(types),
        'severity': random.choice(severities),
        'time': datetime.datetime.now().strftime("%H:%M:%S"),
        'country': random.choice(["Russia", "China", "North Korea", "USA", "Brazil"]),
        'confidence': random.randint(70, 99)
    }
    THREATS.append(new_threat)
    return jsonify(THREATS[-10:][::-1])

@app.route('/api/stats')
def stats():
    return jsonify({
        'total_threats': len(THREATS) + 1247,
        'blocked': 984,
        'critical': 42,
        'active_ips': 156
    })

@app.route('/api/report')
def report():
    buffer = io.BytesIO()
    p = canvas.Canvas(buffer, pagesize=letter)
    p.setFont("Helvetica-Bold", 18)
    p.drawString(50, 750, "Threat Intelligence Report")
    p.setFont("Helvetica", 11)
    p.drawString(50, 730, f"Generated: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    p.drawString(50, 710, f"Total Threats Analyzed: {len(THREATS) + 1247}")
    p.drawString(50, 690, f"Blocked: 984 | Critical: 42")
    y = 660
    p.setFont("Helvetica-Bold", 12)
    p.drawString(50, y, "Recent Threats:")
    y -= 20
    p.setFont("Helvetica", 10)
    for t in THREATS[-15:]:
        line = f"{t.get('time','')} | {t.get('ip','')} | {t.get('threat_type', t.get('type',''))} | {t.get('severity','')}"
        p.drawString(50, y, line[:110])
        y -= 18
        if y < 50:
            p.showPage(); y = 750
    p.showPage()
    p.save()
    buffer.seek(0)
    return send_file(buffer, as_attachment=True, download_name="Threat_Report.pdf", mimetype="application/pdf")

if __name__ == '__main__':
    port=int(os.environ.get("PORT",5000))
    app.run(host="0.0.0.0",port=port)
