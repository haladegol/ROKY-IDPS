import re

def main():
    with open('utils/email_templates.py', 'r', encoding='utf-8') as f:
        content = f.read()

    # The goal is to replace the first <p class="alert-..."> and the immediately following <p>...</p> with {alert_header_block}
    
    # Let's match:
    # <p class="alert-critical">🚨 [CRITICAL] Intrusion Attempt Detected</p>
    # <p>Immediate action required. An active intrusion attempt has been detected and neutralized by the IPDS.</p>
    
    patterns = [
        # Intrusion
        r'<p class="alert-critical">🚨 \[CRITICAL\] Intrusion Attempt Detected</p>\n<p>Immediate action required\. An active intrusion attempt has been detected and neutralized by the IPDS\.</p>',
        # Malware
        r'<p class="alert-critical">☣️ \[CRITICAL\] Malware/Ransomware Activity Detected</p>\n<p>Possible active ransomware or malware infection prevented on the network\.</p>',
        # Health
        r'<p class="alert-critical">⚠️ \[ALERT\] IPDS System Health Notification</p>\n<p>The IPDS protection engine has registered a system health event\.</p>',
        # Policy
        r'<p class="alert-high">🛑 \[HIGH\] Critical Policy Violation</p>\n<p>A security policy has been violated that indicates high risk\.</p>',
        # Anomaly
        r'<p class="alert-high">📈 \[HIGH\] Anomalous Traffic Detected</p>\n<p>A significant traffic anomaly has been detected, possibly a DDoS attack or aggressive scanning activity\.</p>',
        # Auth
        r'<p class="alert-high">🔐 \[HIGH\] Brute-Force / Authentication Alert</p>\n<p>Repeated failed authentication attempts detected against a critical service\.</p>',
        # Action
        r'<p class="alert-high">🛡️ \{event_title\}</p>\n<p>\{event_description\}</p>',
        # Login
        r'<p class="alert-high" style="color: \{accent_color\};">✅ \[INFO\] Successful Login Event</p>\n<p>A user has successfully authenticated and accessed the ROKY-IDPS dashboard\.</p>',
        # DB Login
        r'<p class="alert-high" style="color: \{accent_color\};">✅ \[INFO\] Database Access Event</p>\n<p>A user has successfully authenticated and established a connection to the ROKY Secure Database\.</p>',
        # Root Login
        r'<p class="alert-high" style="color: #ffaa00;">⚠️ \[WARNING\] ROKY Root Elevation Event</p>\n<p>An administrator has successfully authenticated and elevated privileges to <strong>ROKY ROOT</strong>\.</p>'
    ]

    for p in patterns:
        content = re.sub(p, '{alert_header_block}', content)

    with open('utils/email_templates.py', 'w', encoding='utf-8') as f:
        f.write(content)

if __name__ == '__main__':
    main()
