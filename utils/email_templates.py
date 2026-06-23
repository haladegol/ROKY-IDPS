"""Email templates for HADES Watchdog Alerts."""

def build_email_html(body, config=None, alert_type=None):
    import re
    # Default values
    bg_color = "#050e0c"
    primary_color = "#285A48"
    header_text = "ROKY Watchdog Protocol"
    footer_text = "Generated automatically by Hierarchical Anomaly Detection & Elimination System<br>Intrusion Detection & Prevention System (HADES-IDPS)."
    
    font_family = "sans-serif"
    font_size = "14px"
    alignment = "center"
    secondary_bg_color = "#091413"
    radius = "8px"
    accent_color = "#B0E4CC"
    text_color = "#e0e0e0"
    btn_style = "filled"
    show_logo = True
    show_recs = True
    show_metrics = False
    
    if config:
        bg_color = getattr(config, 'email_bg_color', bg_color) or bg_color
        primary_color = getattr(config, 'email_primary_color', primary_color) or primary_color
        header_text = getattr(config, 'email_header_text', header_text) or header_text
        footer_text = getattr(config, 'email_footer_text', footer_text) or footer_text
        
        font_family = getattr(config, 'email_font', font_family) or font_family
        font_size = getattr(config, 'email_font_size', font_size) or font_size
        alignment = getattr(config, 'email_alignment', alignment) or alignment
        secondary_bg_color = getattr(config, 'email_secondary_bg_color', secondary_bg_color) or secondary_bg_color
        radius = getattr(config, 'email_radius', radius) or radius
        accent_color = getattr(config, 'email_accent_color', accent_color) or accent_color
        text_color = getattr(config, 'email_text_color', text_color) or text_color
        btn_style = getattr(config, 'email_button_style', btn_style) or btn_style
        show_logo = getattr(config, 'email_show_logo', True)
        show_recs = getattr(config, 'email_show_recs', True)
        show_metrics = getattr(config, 'email_show_metrics', False)
        critical_color = getattr(config, 'email_critical_color', "#ff4444") or "#ff4444"
    else:
        critical_color = "#ff4444"

    if not show_recs:
        body = re.sub(r'<p><strong>ROKY Recommended.*?</ul>', '', body, flags=re.IGNORECASE|re.DOTALL)
        body = re.sub(r'<p><strong>ROKY Recommended.*?</ol>', '', body, flags=re.IGNORECASE|re.DOTALL)

    logo_html = ""
    if show_logo:
        logo_html = f'<img src="cid:hades_logo" alt="Logo" style="width: 120px; margin-bottom: 15px; border-radius: 50%;">'

    metrics_html = ""
    if show_metrics:
        import psutil
        cpu = psutil.cpu_percent()
        ram = psutil.virtual_memory().percent
        metrics_html = f"""
        <div style="margin-top: 25px; padding: 15px; border-top: 1px solid {primary_color}; font-size: 11px; text-align: left; background: rgba(0,0,0,0.2); border-radius: {radius};">
            <strong style="color: {accent_color};">System Diagnostics:</strong><br>
            CPU Usage: {cpu}% &nbsp;|&nbsp; Memory Usage: {ram}%
        </div>
        """

    btn_css = f"background-color: {primary_color}; color: #ffffff; border: 1px solid {primary_color};"
    if btn_style == "outlined":
        btn_css = f"background-color: transparent; color: {accent_color}; border: 1px solid {primary_color};"
    elif btn_style == "minimalist":
        btn_css = f"background-color: transparent; color: {accent_color}; border: none; text-decoration: underline;"

    # Inject colors into the body template if needed
    body = body.replace("{primary_color}", primary_color)
    body = body.replace("{accent_color}", accent_color)

    # Inline all classes for email clients
    body = body.replace('class="alert-critical"', f'style="color: {critical_color}; font-weight: bold; font-size: 1.2em; margin-top:0;"')
    body = body.replace('class="alert-high"', 'style="font-size: 1.2rem; font-weight: bold; border-bottom: 2px solid; padding-bottom: 10px;"')
    
    # Primary Button
    body = body.replace('class="btn-primary"', f'style="display: inline-block; padding: 10px 20px; border-radius: {radius}; font-weight: bold; margin-top: 20px; margin-right: 10px; {btn_css} text-decoration: none;"')
    
    # Secondary Button
    sec_bg = getattr(config, 'email_secondary_bg_color', '#2a2d3e') if config else '#2a2d3e'
    body = body.replace('class="btn-secondary"', f'style="display: inline-block; padding: 10px 20px; border-radius: {radius}; font-weight: bold; margin-top: 20px; background-color: {sec_bg}; border: 1px solid {accent_color}; color: #ffffff; text-decoration: none;"')
    
    body = body.replace('<table', '<table style="width: 100%; border-collapse: collapse; margin-top: 20px;"')
    body = body.replace('<th', f'<th style="text-align: left; padding: 8px; border-bottom: 1px solid {accent_color}; color: {accent_color};"')
    body = body.replace('<td', '<td style="padding: 8px; border-bottom: 1px solid rgba(255,255,255,0.1);"')
    body = body.replace('class="code-block"', f'style="background: #111; padding: 15px; border-left: 4px solid {accent_color}; font-family: monospace; color: #fff;"')

    # Custom Headers Injection
    if '{alert_header_block}' in body and alert_type:
        defaults = {
            'auth': ('🔐 [HIGH] Failed Authentication Event', 'A user failed to authenticate properly, indicating potential brute-force.'),
            'login': ('✅ [INFO] Successful Login Event', 'A user has successfully authenticated and accessed the dashboard.'),
            'dblogin': ('✅ [INFO] Database Access Event', 'A user has successfully authenticated and established a connection.'),
            'rootlogin': ('⚠️ [WARNING] ROKY Root Elevation Event', 'An administrator has successfully authenticated and elevated privileges.'),
            'action': ('🚨 [ACTION] ROKY Enforcement Event', 'An automated or manual enforcement action has been executed.'),
            'intrusion': ('🚨 [CRITICAL] Intrusion Attempt Detected', 'Immediate action required. An active intrusion attempt has been detected and neutralized by the IPDS.')
        }
        
        title, desc = defaults.get(alert_type, ('System Alert', 'An event occurred.'))
        
        if config and hasattr(config, 'email_custom_texts') and config.email_custom_texts and config.email_custom_texts != '{}':
            import json
            try:
                customs = json.loads(config.email_custom_texts)
                if alert_type in customs:
                    if customs[alert_type].get('title'): title = customs[alert_type]['title']
                    if customs[alert_type].get('desc'): desc = customs[alert_type]['desc']
            except:
                pass
        title_color = critical_color if alert_type == 'intrusion' else accent_color
        header_html = f'<p style="font-size: 1.2rem; font-weight: bold; border-bottom: 2px solid {title_color}; padding-bottom: 10px; color: {title_color}; margin-top: 0;">{title}</p>\n<p>{desc}</p>'
        body = body.replace('{alert_header_block}', header_html)
    return f"""<!DOCTYPE html>
<html>
<head>
    <meta charset="utf-8">
</head>
<body style="font-family: {font_family}; background-color: {bg_color}; color: {text_color}; padding: 20px; line-height: 1.6; font-size: {font_size}; margin: 0;">
    <div style="max-width: 600px; margin: 0 auto; background-color: {secondary_bg_color}; padding: 30px; border-radius: {radius}; border: 1px solid {primary_color}; box-shadow: 0 4px 15px rgba(0,0,0,0.5);">
        <div style="text-align: {alignment}; border-bottom: 2px solid {primary_color}; padding-bottom: 20px; margin-bottom: 20px;">
            {logo_html}
            <h2 style="margin:0; color: #e0e0e0;">{header_text}</h2>
        </div>
        <div style="font-size: {font_size}; color: {text_color};">
            {body}
            {metrics_html}
        </div>
        <div style="margin-top: 30px; font-size: 12px; text-align: {alignment}; color: {primary_color}; border-top: 1px solid #1a3329; padding-top: 20px;">
            <p style="margin-bottom:5px;">{footer_text}</p>
            <p><a href="http://127.0.0.1:5000/dashboard" style="color: {primary_color}; text-decoration:none;">Open HADES Console</a></p>
        </div>
    </div>
</body>
</html>
"""

# 1. Confirmed Intrusion Attempt (Critical)
INTRUSION_TEMPLATE = """
{alert_header_block}

<table>
    <tr><th>Timestamp:</th><td>{timestamp}</td></tr>
    <tr><th>Severity:</th><td>Critical</td></tr>
    <tr><th>Source IP:</th><td>{src_ip}</td></tr>
    <tr><th>Destination IP:</th><td>{dst_ip}</td></tr>
    <tr><th>Attack Signature:</th><td>{signature_name}</td></tr>
</table>

<p><strong>ROKY Recommended Action:</strong></p>
<ol>
    <li>Check if the target system is vulnerable to this specific attack.</li>
    <li>Source IP <strong>{src_ip}</strong> has been auto-blocked at the perimeter firewall.</li>
    <li>Review {dst_ip} logs for any follow-up connections.</li>
</ol>

<div style="margin-top: 20px;">
    <a href="http://127.0.0.1:5000/dashboard" class="btn-primary">Open ROKY Application</a>
    <a href="http://127.0.0.1:5000/system-logs" class="btn-secondary">Open the Logs in ROKY</a>
</div>
"""

# 2. Malware & Payload Delivery (High)
MALWARE_TEMPLATE = """
{alert_header_block}

<table>
    <tr><th>Timestamp:</th><td>{timestamp}</td></tr>
    <tr><th>Severity:</th><td>Critical</td></tr>
    <tr><th>Infected Source:</th><td>{src_ip}</td></tr>
    <tr><th>Malware Signature:</th><td>{signature_name}</td></tr>
    <tr><th>Target IP:</th><td>{dst_ip}</td></tr>
</table>

<p><strong>ROKY Recommended Action:</strong></p>
<ol>
    <li>Isolate <strong>{src_ip}</strong> from the network immediately (disable switch port or quarantine via EDR).</li>
    <li>The connection to the malicious entity has been dropped by HADES.</li>
    <li>Initiate incident response and check backup integrity.</li>
</ol>

<div style="margin-top: 20px;">
    <a href="http://127.0.0.1:5000/dashboard" class="btn-primary">Open ROKY Application</a>
    <a href="http://127.0.0.1:5000/system-logs" class="btn-secondary">Open the Logs in ROKY</a>
</div>
"""

# 3. System Health & Diagnostics (Info)
HEALTH_TEMPLATE = """
{alert_header_block}

<table>
    <tr><th>Timestamp:</th><td>{timestamp}</td></tr>
    <tr><th>Component:</th><td>{component}</td></tr>
    <tr><th>Event Type:</th><td>{event_type}</td></tr>
</table>

<p><strong>Details:</strong></p>
<div class="code-block">{details}</div>

<p><strong>ROKY Recommended Action:</strong></p>
<ol>
    <li>Log into the IPDS management console and verify system resources (disk, RAM, CPU).</li>
    <li>Check the System Logs to identify the root cause of the failure.</li>
    <li>If the sensor is down, attempt to restart it via the terminal.</li>
</ol>

<div style="margin-top: 20px;">
    <a href="http://127.0.0.1:5000/dashboard" class="btn-primary">Open ROKY Application</a>
    <a href="http://127.0.0.1:5000/system-logs" class="btn-secondary">Open the Logs in ROKY</a>
</div>
"""

# 4. Policy Violation (Medium)
POLICY_TEMPLATE = """
{alert_header_block}

<table>
    <tr><th>Timestamp:</th><td>{timestamp}</td></tr>
    <tr><th>Severity:</th><td>High</td></tr>
    <tr><th>Source IP:</th><td>{src_ip}</td></tr>
    <tr><th>Destination IP:</th><td>{dst_ip}</td></tr>
    <tr><th>Policy Triggered:</th><td>{policy_name}</td></tr>
</table>

<p><strong>Details:</strong></p>
<div class="code-block">{details}</div>

<p><strong>ROKY Recommended Action:</strong></p>
<ol>
    <li>Verify if the traffic was authorized by a change request.</li>
    <li>If not, investigate <strong>{src_ip}</strong> for potential data staging or misconfiguration.</li>
    <li>HADES has actively rejected this unauthorized traffic.</li>
</ol>

<div style="margin-top: 20px;">
    <a href="http://127.0.0.1:5000/dashboard" class="btn-primary">Open ROKY Application</a>
    <a href="http://127.0.0.1:5000/system-logs" class="btn-secondary">Open the Logs in ROKY</a>
</div>
"""

# 5. ML Anomaly Detection (Medium/High depending on context)
ANOMALY_TEMPLATE = """
{alert_header_block}

<table>
    <tr><th>Timestamp:</th><td>{timestamp}</td></tr>
    <tr><th>Anomaly Type:</th><td>{anomaly_type}</td></tr>
    <tr><th>Source IP:</th><td>{src_ip}</td></tr>
    <tr><th>Target IP:</th><td>{dst_ip}</td></tr>
</table>

<p><strong>Details:</strong></p>
<div class="code-block">{details}</div>

<p><strong>ROKY Recommended Action:</strong></p>
<ul>
    <li>If DDoS: Enable scrubbing center / blackhole routing for the target.</li>
    <li>If internal scan: Immediately isolate <strong>{src_ip}</strong> and investigate with AV/EDR.</li>
    <li>HADES has engaged dynamic rate-limiting and auto-blacklisting for the offender.</li>
</ul>

<div style="margin-top: 20px;">
    <a href="http://127.0.0.1:5000/dashboard" class="btn-primary">Open ROKY Application</a>
    <a href="http://127.0.0.1:5000/system-logs" class="btn-secondary">Open the Logs in ROKY</a>
</div>
"""

# 6. Admin Authentication & OTP
AUTH_TEMPLATE = """
{alert_header_block}

<table>
    <tr><th>Timestamp:</th><td>{timestamp}</td></tr>
    <tr><th>Target Service:</th><td>{service}</td></tr>
    <tr><th>Attacker/User:</th><td>{user_ip}</td></tr>
    <tr><th>Status:</th><td>{status}</td></tr>
</table>

<p><strong>Details:</strong></p>
<div class="code-block">{details}</div>

<p><strong>ROKY Recommended Action:</strong></p>
<ol>
    <li>If the IP is external, manually block it at the perimeter firewall.</li>
    <li>Verify that the target service has strong credentials and MFA is enforced.</li>
    <li>If attempts were successful at any point, initiate incident response immediately.</li>
</ol>

<div style="margin-top: 20px;">
    <a href="http://127.0.0.1:5000/dashboard" class="btn-primary">Open ROKY Application</a>
    <a href="http://127.0.0.1:5000/system-logs" class="btn-secondary">Open the Logs in ROKY</a>
</div>
"""

# 7. OTP Verification Code
OTP_TEMPLATE = """
<p>Hello <strong>{username}</strong>,</p>
<p>Your one-time login verification code is:</p>
<div style="text-align:center;margin:28px 0;">
    <span style="font-size:2.8rem;font-weight:800;letter-spacing:14px;
                color:{accent_color};background:rgba(0,0,0,0.3);padding:18px 28px;
                border-radius:10px;border:2px solid {primary_color};
                font-family:monospace;">{otp}</span>
</div>
<p style="color:#aaa;font-size:0.88rem;">This code expires in <strong>5 minutes</strong>.<br>
If you did not attempt to log in, please ignore this email.</p>
"""

# 8. Generic Action/Status Alert
ACTION_TEMPLATE = """
{alert_header_block}

<table>
    <tr><th>Target:</th><td>{target}</td></tr>
    <tr><th>Action By:</th><td>{admin}</td></tr>
    <tr><th>Details:</th><td>{details}</td></tr>
</table>
"""

# 9. Successful Login Alert
LOGIN_TEMPLATE = """
{alert_header_block}

<table>
    <tr><th>Timestamp:</th><td>{timestamp}</td></tr>
    <tr><th>Target System:</th><td>ROKY-IDPS Dashboard</td></tr>
    <tr><th>User:</th><td>{username}</td></tr>
    <tr><th>IP Address:</th><td>{ip_address}</td></tr>
</table>

<p><strong>Details:</strong></p>
<div class="code-block">OTP Verification Passed. User session initiated.</div>

<p><strong>ROKY Recommended Action:</strong></p>
<ol>
    <li>If you do not recognize this login, your credentials may be compromised.</li>
    <li>Immediately change your password and revoke active sessions.</li>
</ol>

<div style="margin-top: 20px;">
    <a href="http://127.0.0.1:5000/dashboard" class="btn-primary">Open ROKY Application</a>
    <a href="http://127.0.0.1:5000/system-logs" class="btn-secondary">Open the Logs in ROKY</a>
</div>
"""

# 10. Database Login Alert
DB_LOGIN_TEMPLATE = """
{alert_header_block}

<table>
    <tr><th>Timestamp:</th><td>{timestamp}</td></tr>
    <tr><th>Target System:</th><td>ROKY Database (SQLite)</td></tr>
    <tr><th>User:</th><td>{username}</td></tr>
    <tr><th>IP Address:</th><td>{ip_address}</td></tr>
</table>

<p><strong>Details:</strong></p>
<div class="code-block">Direct database authentication successful. Data layer accessed.</div>

<p><strong>ROKY Recommended Action:</strong></p>
<ol>
    <li>Ensure this database connection was expected and authorized.</li>
    <li>If unauthorized, immediately rotate the database encryption keys and lock down access.</li>
</ol>

<div style="margin-top: 20px;">
    <a href="http://127.0.0.1:5000/dashboard" class="btn-primary">Open ROKY Application</a>
    <a href="http://127.0.0.1:5000/system-logs" class="btn-secondary">Open the Logs in ROKY</a>
</div>
"""

# 11. Root Login Alert
ROOT_LOGIN_TEMPLATE = """
{alert_header_block}

<table>
    <tr><th>Timestamp:</th><td>{timestamp}</td></tr>
    <tr><th>Target System:</th><td>ROKY-IDPS Root Access</td></tr>
    <tr><th>User:</th><td>{username}</td></tr>
    <tr><th>IP Address:</th><td>{ip_address}</td></tr>
</table>

<p><strong>Details:</strong></p>
<div class="code-block">Secondary authentication passed. Full system override enabled.</div>

<p><strong>ROKY Recommended Action:</strong></p>
<ol>
    <li>Verify that this root elevation was planned and authorized.</li>
    <li>Root access allows overriding critical firewalls and policies.</li>
</ol>

<div style="margin-top: 20px;">
    <a href="http://127.0.0.1:5000/dashboard" class="btn-primary">Open ROKY Application</a>
    <a href="http://127.0.0.1:5000/system-logs" class="btn-secondary">Open the Logs in ROKY</a>
</div>
"""
