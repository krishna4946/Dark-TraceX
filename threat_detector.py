import re

class ThreatDetector:
    """AI Rule-Based Threat Detection Engine"""
    def __init__(self):
        self.sql_patterns = [r"union.*select", r"drop table", r"' or '1'='1", r"or 1=1", r"--"]
        self.xss_patterns = [r"<script", r"alert\(", r"onerror=", r"javascript:"]
        self.brute_patterns = [r"failed password", r"login failed", r"invalid user", r"authentication failure"]
        self.scan_patterns = [r"nmap", r"port scan", r"masscan"]

    def analyze(self, log):
        log_lower = log.lower()
        score = 0
        threat_type = "Normal Traffic"
        severity = "Low"
        recommendation = "No action required. Traffic appears benign."

        for p in self.sql_patterns:
            if re.search(p, log_lower):
                score += 85; threat_type = "SQL Injection Attack"; severity = "Critical"
                recommendation = "Block IP immediately, audit database logs and patch input validation."
                break
        if score == 0:
            for p in self.xss_patterns:
                if re.search(p, log_lower):
                    score += 75; threat_type = "Cross-Site Scripting (XSS)"; severity = "High"
                    recommendation = "Sanitize user input, enable CSP headers and block payload."
                    break
        if score == 0:
            for p in self.brute_patterns:
                if re.search(p, log_lower):
                    score += 60; threat_type = "Brute Force Attempt"; severity = "Medium"
                    recommendation = "Rate-limit this IP, enforce account lockout and enable MFA."
                    break
        if score == 0:
            for p in self.scan_patterns:
                if re.search(p, log_lower):
                    score += 50; threat_type = "Port Scanning / Reconnaissance"; severity = "Medium"
                    recommendation = "Block scanner IP and review exposed ports."
                    break

        confidence = min(99, score + 10) if score > 0 else 12
        ip_match = re.search(r"\d+\.\d+\.\d+\.\d+", log)
        ip = ip_match.group(0) if ip_match else "Unknown"

        return {"ip": ip, "threat_type": threat_type, "severity": severity,
                "score": score, "confidence": confidence, "is_threat": score > 40,
                "recommendation": recommendation, "log": log}