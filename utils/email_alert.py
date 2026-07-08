import smtplib
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.mime.image import MIMEImage
import os
from flask import current_app

def send_watchdog_alert(subject, body, is_html=True, logo_filename="roky_avatar.png", is_otp=False, to_email=None):
    """Send a real-time watchdog email alert using the configured SMTP server."""
    # We must be within a Flask app context to read current_app.config
    try:
        from models.database import AlertConfig
        config = AlertConfig.query.first()
        if config and not getattr(config, 'email_notifications', True) and not is_otp:
            print("Watchdog Alert: Email notifications are globally disabled in settings.")
            return

        host    = current_app.config.get('SMTP_HOST', '127.0.0.1')
        port    = int(current_app.config.get('SMTP_PORT', 1025))
        user    = current_app.config.get('SMTP_USER', '')
        pwd     = current_app.config.get('SMTP_PASS', '')
        sender  = current_app.config.get('SMTP_SENDER', 'noreply@hades-idps.ai')
        use_tls = current_app.config.get('SMTP_USE_TLS', False)
        
        to_addr = to_email if to_email else (user if user else sender)
        
        if not to_addr:
            print("Watchdog Alert: No recipient email configured (SMTP_USER is empty).")
            return

        msg = MIMEMultipart('related')
        msg['Subject'] = subject
        msg['From']    = sender
        msg['To']      = to_addr
        
        msg_alternative = MIMEMultipart('alternative')
        msg.attach(msg_alternative)
        
        if is_html:
            msg_alternative.attach(MIMEText(body, 'html', 'utf-8'))
        else:
            msg_alternative.attach(MIMEText(body, 'plain', 'utf-8'))

        # Attach inline image for HTML emails
        if is_html:
            try:
                logo_path = os.path.join(current_app.root_path, 'static', 'img', logo_filename)
                if os.path.exists(logo_path):
                    with open(logo_path, 'rb') as img_file:
                        msg_image = MIMEImage(img_file.read())
                        msg_image.add_header('Content-ID', '<hades_logo>')
                        msg_image.add_header('Content-Disposition', 'inline')
                        msg.attach(msg_image)
            except Exception as img_err:
                print(f"Watchdog alert: failed to attach logo - {img_err}")

        import time
        max_retries = 3
        retry_delay = 2
        
        for attempt in range(max_retries):
            try:
                if use_tls:
                    with smtplib.SMTP(host, port, timeout=10) as srv:
                        srv.ehlo()
                        srv.starttls()
                        srv.ehlo()
                        if user and pwd:
                            srv.login(user, pwd)
                        srv.sendmail(sender, [to_addr], msg.as_string())
                else:
                    with smtplib.SMTP(host, port, timeout=10) as srv:
                        srv.sendmail(sender, [to_addr], msg.as_string())
                        
                print(f"Watchdog alert email successfully sent to {to_addr}")
                break
            except Exception as inner_e:
                if attempt < max_retries - 1:
                    print(f"Watchdog alert email failed (Attempt {attempt+1}/{max_retries}): {inner_e}. Retrying in {retry_delay}s...")
                    time.sleep(retry_delay)
                    retry_delay *= 2
                else:
                    raise inner_e
    except Exception as e:
        print(f"Watchdog alert email failed to send after retries: {e}")
