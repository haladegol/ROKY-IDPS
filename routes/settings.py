"""Settings routes — user preferences and configuration."""
from flask import Blueprint, render_template, redirect, url_for, request, flash, jsonify, current_app
from flask_login import login_required, current_user
from models.database import db, AlertConfig, SystemLog
from utils.stats import get_session_severity_counts
import os

settings_bp = Blueprint("settings", __name__)


def _env_path():
    """Absolute path to the project .env file."""
    return os.path.join(os.path.dirname(os.path.dirname(__file__)), '.env')


def _read_env():
    """Parse .env into a dict."""
    env = {}
    path = _env_path()
    if os.path.exists(path):
        with open(path, encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith('#') and '=' in line:
                    k, _, v = line.partition('=')
                    env[k.strip()] = v.strip()
    return env


def _write_env_key(key, value):
    """Update or append a single key=value in the .env file."""
    path = _env_path()
    lines = []
    found = False
    if os.path.exists(path):
        with open(path, encoding='utf-8') as f:
            lines = f.readlines()
    new_lines = []
    for line in lines:
        stripped = line.strip()
        if stripped.startswith(f'{key}=') or stripped == key:
            new_lines.append(f'{key}={value}\n')
            found = True
        else:
            new_lines.append(line)
    if not found:
        if new_lines and not new_lines[-1].endswith('\n'):
            new_lines.append('\n')
        new_lines.append(f'{key}={value}\n')
    with open(path, 'w', encoding='utf-8') as f:
        f.writelines(new_lines)


@settings_bp.route("/settings")
@login_required
def index():
    config = AlertConfig.query.filter_by(user_id=current_user.id).first()
    if not config:
        config = AlertConfig(user_id=current_user.id)
        db.session.add(config)
        db.session.commit()

    severity_counts = get_session_severity_counts(current_user.id)
    env = _read_env()
    smtp_cfg = {
        'host':   env.get('SMTP_HOST',   'smtp.gmail.com'),
        'port':   env.get('SMTP_PORT',   '587'),
        'user':   env.get('SMTP_USER',   ''),
        'pass':   env.get('SMTP_PASS',   ''),
        'sender': env.get('SMTP_SENDER', ''),
    }
    import json
    try:
        custom_texts = json.loads(config.email_custom_texts) if config.email_custom_texts and config.email_custom_texts != '{}' else {}
    except Exception:
        custom_texts = {}

    return render_template("settings.html", config=config,
                           severity_counts=severity_counts, smtp_cfg=smtp_cfg, custom_texts=custom_texts)

@settings_bp.route("/settings/smtp/save", methods=["POST"])
@login_required
def smtp_save():
    if not current_user.is_admin:
        flash("Administrator access required.", "error")
        return redirect(url_for("settings.index"))

    host   = request.form.get('smtp_host',   '').strip()
    port   = request.form.get('smtp_port',   '587').strip()
    user   = request.form.get('smtp_user',   '').strip()
    sender = request.form.get('smtp_sender', '').strip() or user
    new_pass = request.form.get('smtp_pass', '').strip()

    # Keep the existing password if the field was left blank
    if not new_pass:
        new_pass = _read_env().get('SMTP_PASS', '')

    for k, v in [('SMTP_HOST', host), ('SMTP_PORT', port),
                  ('SMTP_USER', user), ('SMTP_PASS', new_pass), ('SMTP_SENDER', sender)]:
        _write_env_key(k, v)

    # Hot-reload into running app config
    current_app.config['SMTP_HOST']    = host
    current_app.config['SMTP_PORT']    = int(port) if port.isdigit() else 587
    current_app.config['SMTP_USER']    = user
    current_app.config['SMTP_PASS']    = new_pass
    current_app.config['SMTP_SENDER']  = sender
    current_app.config['SMTP_USE_TLS'] = host not in ('', '127.0.0.1', 'localhost')

    db.session.add(SystemLog(level="INFO", event="SMTP Config Updated",
                              details=f"Admin {current_user.username} updated SMTP to {host}:{port}"))
    db.session.commit()
    flash("SMTP configuration saved. Use 'Send Test Email' to verify it works.", "success")
    return redirect(url_for("settings.index") + '#notifications')


@settings_bp.route("/settings/smtp/test", methods=["POST"])
@login_required
def smtp_test():
    """Fire a live test email to the logged-in user's address."""
    import smtplib
    from email.mime.text import MIMEText

    host    = current_app.config.get('SMTP_HOST',   '127.0.0.1')
    port    = int(current_app.config.get('SMTP_PORT',  1025))
    user    = current_app.config.get('SMTP_USER',   '')
    pwd     = current_app.config.get('SMTP_PASS',   '')
    sender  = current_app.config.get('SMTP_SENDER', 'noreply@roky-idps.ai')
    use_tls = current_app.config.get('SMTP_USE_TLS', False)
    to_addr = current_user.email.strip()

    body = (
        f"Hello {current_user.username},\n\n"
        "This is a test email from ROKY-IDPS to confirm your SMTP configuration is working correctly.\n\n"
        "If you received this, your Gmail SMTP relay is properly configured and will deliver "
        "real password reset emails to your users.\n\n"
        "-- ROKY-IDPS Security Engine"
    )
    msg = MIMEText(body, 'plain', 'us-ascii')
    msg['Subject'] = "[ROKY-IDPS] SMTP Test — Connection Verified"
    msg['From']    = sender
    msg['To']      = to_addr

    try:
        if use_tls:
            with smtplib.SMTP(host, port, timeout=10) as srv:
                srv.ehlo(); srv.starttls(); srv.ehlo()
                if user and pwd:
                    srv.login(user, pwd)
                srv.sendmail(sender, [to_addr], msg.as_string())
        else:
            with smtplib.SMTP(host, port, timeout=5) as srv:
                srv.sendmail(sender, [to_addr], msg.as_string())
        return jsonify({'ok': True,  'msg': f'Test email sent to {to_addr}'})
    except Exception as exc:
        return jsonify({'ok': False, 'msg': str(exc)})


@settings_bp.route("/settings/update", methods=["POST"])
@login_required
def update():
    config = AlertConfig.query.filter_by(user_id=current_user.id).first()
    if not config:
        config = AlertConfig(user_id=current_user.id)
        db.session.add(config)

    tab = request.form.get("tab", "general")

    if tab == "general":
        config.severity_threshold = request.form.get("severity_threshold", "low")
        config.items_per_page = int(request.form.get("items_per_page", 20))
        ops_mode = request.form.get("ops_mode", "passive")
        if ops_mode == "hybrid":
            config.ips_mode_enabled = True
            config.auto_block_critical = True
            config.ips_brain_mode = False
        elif ops_mode == "active":
            config.ips_mode_enabled = True
            config.auto_block_critical = False
            config.ips_brain_mode = False
        elif ops_mode == "ips_brain":
            config.ips_mode_enabled = True
            config.auto_block_critical = True
            config.ips_brain_mode = True
        else:  # passive
            config.ips_mode_enabled = False
            config.auto_block_critical = False
            config.ips_brain_mode = False
        flash("General settings updated successfully.", "success")

    elif tab == "ips":
        # Tier 2 Logic
        config.ips_inline_filtering = "ips_inline_filtering" in request.form
        config.ips_rst_injection = "ips_rst_injection" in request.form
        config.ips_dynamic_shunning = "ips_dynamic_shunning" in request.form
        config.ips_rate_limiting = "ips_rate_limiting" in request.form
        config.ips_protocol_normalization = "ips_protocol_normalization" in request.form
        config.ips_payload_sanitization = "ips_payload_sanitization" in request.form
        config.ips_signature_matching = "ips_signature_matching" in request.form
        config.ips_anomaly_detection = "ips_anomaly_detection" in request.form
        config.ips_virtual_patching = "ips_virtual_patching" in request.form
        config.ips_vlan_steering = "ips_vlan_steering" in request.form
        
        # Tier 3 & Operational Logic
        config.ips_bypass_mode = "ips_bypass_mode" in request.form
        config.ips_json_logging = "ips_json_logging" in request.form
        config.ips_reputation_check = "ips_reputation_check" in request.form
        config.ips_protocol_analysis = "ips_protocol_analysis" in request.form
        config.ips_stream_reassembly = "ips_stream_reassembly" in request.form
        config.ips_file_hashing = "ips_file_hashing" in request.form

        # Tier 4 Logic
        config.ips_geoip_filtering = "ips_geoip_filtering" in request.form
        config.ips_ddos_protection = "ips_ddos_protection" in request.form

        flash("Advanced IPS configurations updated.", "success")

    elif tab == "notifications":
        config.email_notifications = "email_notifications" in request.form
        config.roky_auth_enabled = "roky_auth_enabled" in request.form
        config.roky_login_enabled = "roky_login_enabled" in request.form
        config.roky_db_login_enabled = "roky_db_login_enabled" in request.form
        config.roky_root_login_enabled = "roky_root_login_enabled" in request.form
        
        # IP Block Email Overrides
        if "ip_block_email_subject" in request.form:
            config.ip_block_email_subject = request.form.get("ip_block_email_subject")
        if "ip_block_email_body" in request.form:
            config.ip_block_email_body = request.form.get("ip_block_email_body")
            
        flash("Notification settings updated successfully.", "success")

    elif tab == "email_design":
        config.email_primary_color = request.form.get("email_primary_color", "#285A48")
        config.email_bg_color = request.form.get("email_bg_color", "#050e0c")
        config.email_secondary_bg_color = request.form.get("email_secondary_bg_color", "#091413")
        config.email_header_text = request.form.get("email_header_text", "ROKY Watchdog Protocol")
        config.email_footer_text = request.form.get("email_footer_text", "Generated automatically by ROKY-IDPS.")
        config.email_logo = request.form.get("email_logo", "roky_avatar.png")
        config.ip_block_email_subject = request.form.get("ip_block_email_subject", "[ROKY-IDPS] Critical: IP Address Blocked")
        config.ip_block_email_body = request.form.get("ip_block_email_body", "ROKY has intercepted a critical anomaly from an external IP address and actively severed the connection.\n\nSignatures Tripped:\n{signatures}\n\nThreat Metrics:\nConfidence: {confidence}\nDuration: {duration}")
        
        config.email_font = request.form.get("email_font", "sans-serif")
        config.email_font_size = request.form.get("email_font_size", "14px")
        config.email_alignment = request.form.get("email_alignment", "center")
        config.email_radius = request.form.get("email_radius", "8px")
        config.email_accent_color = request.form.get("email_accent_color", "#B0E4CC")
        config.email_text_color = request.form.get("email_text_color", "#e0e0e0")
        config.email_critical_color = request.form.get("email_critical_color", "#ff4444")
        config.email_button_style = request.form.get("email_button_style", "filled")
        config.email_subject_prefix = request.form.get("email_subject_prefix", "[ROKY Watchdog] ")
        config.email_show_logo = "email_show_logo" in request.form
        config.email_show_recs = "email_show_recs" in request.form
        config.email_show_metrics = "email_show_metrics" in request.form
        
        # Email Alert Triggers & ROKY Notifications (Saved to JSON)
        new_notifications = dict(config.notification_settings or {})
        new_notifications['alert_auth_enabled'] = "alert_auth_enabled" in request.form
        new_notifications['alert_otp_enabled'] = "alert_otp_enabled" in request.form
        new_notifications['alert_login_enabled'] = "alert_login_enabled" in request.form
        new_notifications['alert_db_login_enabled'] = "alert_db_login_enabled" in request.form
        new_notifications['alert_root_login_enabled'] = "alert_root_login_enabled" in request.form
        new_notifications['alert_intrusion_enabled'] = "alert_intrusion_enabled" in request.form
        new_notifications['alert_malware_enabled'] = "alert_malware_enabled" in request.form
        new_notifications['alert_health_enabled'] = "alert_health_enabled" in request.form
        new_notifications['alert_policy_enabled'] = "alert_policy_enabled" in request.form
        new_notifications['alert_anomaly_enabled'] = "alert_anomaly_enabled" in request.form
        new_notifications['roky_auth_enabled'] = "roky_auth_enabled" in request.form
        new_notifications['roky_login_enabled'] = "roky_login_enabled" in request.form
        new_notifications['roky_db_login_enabled'] = "roky_db_login_enabled" in request.form
        new_notifications['roky_root_login_enabled'] = "roky_root_login_enabled" in request.form
        
        # SQLAlchemy needs to know JSON was mutated if we modified it in place, 
        # but reassigning a new dict works perfectly.
        config.notification_settings = new_notifications
        
        # Parse Custom Email Texts
        import json
        custom_texts = {}
        for key in request.form:
            if key.startswith('custom_title_') or key.startswith('custom_desc_'):
                alert_type = key.split('_')[2]
                if alert_type not in custom_texts:
                    custom_texts[alert_type] = {}
                
                if key.startswith('custom_title_'):
                    custom_texts[alert_type]['title'] = request.form[key].strip()
                elif key.startswith('custom_desc_'):
                    custom_texts[alert_type]['desc'] = request.form[key].strip()
        
        config.email_custom_texts = json.dumps(custom_texts)
        
        db.session.commit()
        flash("Email design and trigger preferences updated successfully.", "success")

    elif tab == "security":
        current_password = request.form.get("current_password", "")
        new_password = request.form.get("new_password", "")
        confirm_password = request.form.get("confirm_password", "")

        if current_password and new_password:
            if not current_user.check_password(current_password):
                flash("Current password is incorrect.", "error")
                return redirect(url_for("settings.index"))
            if new_password != confirm_password:
                flash("New passwords do not match.", "error")
                return redirect(url_for("settings.index"))
            if len(new_password) < 6:
                flash("Password must be at least 6 characters.", "error")
                return redirect(url_for("settings.index"))

            current_user.set_password(new_password)
            db.session.add(SystemLog(
                level="WARNING", event="Password Changed",
                details=f"User {current_user.username} changed their password."
            ))
            flash("Password updated successfully.", "success")
        else:
            flash("Please fill in all password fields.", "error")
            return redirect(url_for("settings.index"))

    db.session.commit()
    return redirect(url_for("settings.index"))
