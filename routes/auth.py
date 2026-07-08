"""Auth routes: signup, login, logout."""
from flask import Blueprint, render_template, redirect, url_for, request, flash, session, current_app
from flask_login import login_user, logout_user, login_required, current_user
from models.database import db, User, SystemLog, AlertConfig
from functools import wraps
from datetime import datetime, timedelta
import random
import string

auth_bp = Blueprint("auth", __name__)

def roky_root_required(f):
    """Requires the separate, dedicated root password to access sensitive paths."""
    @wraps(f)
    @login_required
    def decorated(*args, **kwargs):
        if not current_user.is_admin:
            flash("Administrator access required for this area.", "error")
            return redirect(url_for("dashboard.index"))
        if not session.get("roky_root_authenticated"):
            flash("Secondary authentication required for ROKY internals.", "warning")
            return redirect(url_for("auth.root_login", next=request.url))
        return f(*args, **kwargs)
    return decorated

def _send_otp_email(email, username, otp):
    """Send the OTP code via the configured SMTP server."""
    from utils.email_templates import OTP_TEMPLATE, build_email_html
    from utils.email_alert import send_watchdog_alert
    
    config = AlertConfig.query.first()
    subj_prefix = getattr(config, 'email_subject_prefix', '[ROKY Watchdog] ')
    subject = f"{subj_prefix}Your Login Verification Code"
    
    body = OTP_TEMPLATE.replace("{username}", username).replace("{otp}", otp)
    html_body = build_email_html(body, config) # OTP doesn't use alert_header_block
    
    logo_name = getattr(config, 'email_logo', 'roky_avatar.png')
    send_watchdog_alert(subject, html_body, logo_filename=logo_name, is_otp=True, to_email=email)

@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard.index"))

    if request.method == "GET":
        session.pop('chat_history', None)

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        user = User.query.filter_by(username=username).first()
        
        # Brute Force Protection
        if user:
            if user.lockout_until:
                if datetime.utcnow() < user.lockout_until:
                    flash(f"Account locked. Try again after {user.lockout_until.strftime('%H:%M:%S')} UTC.", "error")
                    return render_template("login.html")
                else:
                    # Lockout has expired, reset attempts to grant 3 fresh tries
                    user.failed_login_attempts = 0
                    user.lockout_until = None
                    db.session.commit()

            if user.check_password(password):
                # Success! Reset lockout
                user.failed_login_attempts = 0
                user.lockout_until = None
                db.session.commit()
                
                # Generate OTP (Prevent overwrite race condition)

                is_new_otp = False
                if 'login_otp' in session and session.get('login_otp_expiry', 0) > datetime.utcnow().timestamp():
                    otp = session['login_otp']
                else:
                    otp = "".join(random.choices(string.ascii_uppercase + string.digits, k=6))
                    session['login_otp'] = otp
                    session['login_otp_expiry'] = (datetime.utcnow() + timedelta(minutes=5)).timestamp()
                    is_new_otp = True
                
                session['pending_user_id'] = user.id
                
                config = AlertConfig.query.first()
                if config.notification_settings.get('alert_otp_enabled', True):
                    if is_new_otp:
                        _send_otp_email(user.email, user.username, otp)
                        flash("Verification code sent to your email.", "info")
                    else:
                        flash("An existing verification code is still valid. Check your email.", "info")
                else:
                    flash(f"OTP Alert is disabled. Your code is: {otp} (View in Terminal/Logs)", "info")
                    print(f"[*] OTP generated for {username}: {otp}")
                    
                return redirect(url_for("auth.verify_otp"))
            else:
                user.failed_login_attempts = (user.failed_login_attempts or 0) + 1
                if user.failed_login_attempts >= 3:
                    user.lockout_until = datetime.utcnow() + timedelta(minutes=5)
                    flash("Account locked for 5 minutes due to multiple failed login attempts.", "error")
                    
                    # Send Brute Force Alert
                    config = AlertConfig.query.first()
                    if config.notification_settings.get('alert_auth_enabled', True):
                        from utils.email_templates import AUTH_TEMPLATE, build_email_html
                        from utils.email_alert import send_watchdog_alert
                        
                        subj_prefix = getattr(config, 'email_subject_prefix', '[ROKY Watchdog] ')
                        subj = f"{subj_prefix}\U0001f510 HIGH: Account Lockout"
                        timestamp = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")
                        
                        body = (AUTH_TEMPLATE
                                .replace("{timestamp}", timestamp)
                                .replace("{service}", "ROKY Dashboard Login")
                                .replace("{user_ip}", request.remote_addr or "Unknown IP")
                                .replace("{status}", "Account Locked (3 Fails)")
                                .replace("{details}", f"User {username} has been locked out."))
                        
                        html_body = build_email_html(body, config, alert_type='auth')
                        logo_name = getattr(config, 'email_logo', 'roky_avatar.png')
                        send_watchdog_alert(subj, html_body, logo_filename=logo_name)
                        
                    if config.notification_settings.get('roky_auth_enabled', True):
                        flash(f"ROKY: [HIGH ALERT] User {username} locked out (Brute Force detected).", "roky")
                else:
                    flash(f"Invalid credentials. Attempt {user.failed_login_attempts} of 3.", "error")
                db.session.commit()
        else:
            flash("Invalid username or password", "error")

    return render_template("login.html")

@auth_bp.route("/verify-otp", methods=["GET", "POST"])
def verify_otp():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard.index"))

    user_id = session.get('pending_user_id')
    if not user_id:
        flash("Session expired. Please log in again.", "error")
        return redirect(url_for("auth.login"))

    if request.method == "POST":
        action = request.form.get("action", "")
        if action == "resend":
            config = AlertConfig.query.first()
            if config.notification_settings.get('alert_otp_enabled', True):
                user = User.query.get(user_id)
                # Force generate new OTP
                otp = "".join(random.choices(string.ascii_uppercase + string.digits, k=6))
                session['login_otp'] = otp
                session['login_otp_expiry'] = (datetime.utcnow() + timedelta(minutes=5)).timestamp()
                _send_otp_email(user.email, user.username, otp)
                flash("A new verification code has been sent to your email.", "info")
            else:
                flash("OTP Alert is disabled.", "info")
            return redirect(url_for("auth.verify_otp"))

        otp_input = request.form.get("otp_code", request.form.get("otp", "")).strip().replace(" ", "")
        expected_otp = session.get('login_otp')
        expiry = session.get('login_otp_expiry')

        if not expected_otp or not expiry:
            flash("OTP session invalid. Please log in again.", "error")
            return redirect(url_for("auth.login"))

        if datetime.utcnow().timestamp() > expiry:
            flash("Verification code expired. Please log in again.", "error")
            return redirect(url_for("auth.login"))
            
        from flask import current_app
        current_app.logger.warning(f"[*] OTP Verification: Input='{otp_input}', Expected='{expected_otp}'")

        if str(otp_input) == str(expected_otp):
            user = User.query.get(user_id)
            login_user(user, remember=False)
            session.permanent = True
            
            # Clear session data
            session.pop('pending_user_id', None)
            session.pop('login_otp', None)
            session.pop('login_otp_expiry', None)

            db.session.add(SystemLog(level="INFO", event="User Login", details=f"User {user.username} logged in via OTP."))
            db.session.commit()
            
            # Send Successful Login Email
            config = AlertConfig.query.first()
            if config.notification_settings.get('alert_login_enabled', True) or config.notification_settings.get('roky_login_enabled', True):
                from utils.email_templates import LOGIN_TEMPLATE, build_email_html
                from utils.email_alert import send_watchdog_alert
                
                subj_prefix = getattr(config, 'email_subject_prefix', '[ROKY Watchdog] ')
                subj = f"{subj_prefix}✅ Successful Login: {user.username}"
                timestamp = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")
                
                body = (LOGIN_TEMPLATE
                        .replace("{timestamp}", timestamp)
                        .replace("{username}", user.username)
                        .replace("{ip_address}", request.remote_addr or "Unknown IP"))
                
                html_body = build_email_html(body, config, alert_type='login')
                logo_name = getattr(config, 'email_logo', 'roky_avatar.png')
                send_watchdog_alert(subj, html_body, logo_filename=logo_name)

            if config.notification_settings.get('roky_login_enabled', True):
                flash(f"ROKY: User {user.username} successfully authenticated and accessed the dashboard.", "roky")

            flash("Authentication successful. Welcome!", "success")
            return redirect(url_for("dashboard.index"))
        else:
            flash("Invalid verification code.", "error")

    return render_template("verify_otp.html")

@auth_bp.route("/root-auth", methods=["GET", "POST"])
@login_required
def root_login():
    if not current_user.is_admin:
        flash("You are not authorized to access this page.", "error")
        return redirect(url_for("dashboard.index"))

    if session.get("roky_root_authenticated"):
        return redirect(request.args.get("next") or url_for("dashboard.index"))

    if request.method == "POST":
        password = request.form.get("root_password", "")
        if password == current_app.config.get("ROKY_ROOT_PASSWORD", "roky_root_secure_2026"):
            session["roky_root_authenticated"] = True
            config = AlertConfig.query.first()
            if config.notification_settings.get('roky_root_login_enabled', True):
                flash("ROKY: Perimeter secured. Welcome to Root Access.", "roky")
            
            db.session.add(SystemLog(level="WARNING", event="Root Elevation", details=f"User {current_user.username} entered root mode."))
            db.session.commit()
            
            config = AlertConfig.query.first()
            if config.notification_settings.get('alert_root_login_enabled', True) or config.notification_settings.get('roky_root_login_enabled', True):
                from utils.email_templates import ROOT_LOGIN_TEMPLATE, build_email_html
                from utils.email_alert import send_watchdog_alert
                
                subj_prefix = getattr(config, 'email_subject_prefix', '[ROKY Watchdog] ')
                subj = f"{subj_prefix}⚠️ Root Elevation: {current_user.username}"
                timestamp = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")
                
                body = (ROOT_LOGIN_TEMPLATE
                        .replace("{timestamp}", timestamp)
                        .replace("{username}", current_user.username)
                        .replace("{ip_address}", request.remote_addr or "Unknown IP"))
                        
                html_body = build_email_html(body, config, alert_type='rootlogin')
                logo_name = getattr(config, 'email_logo', 'roky_avatar.png')
                send_watchdog_alert(subj, html_body, logo_filename=logo_name)
            
            next_url = request.args.get("next")
            return redirect(next_url or url_for("dashboard.index"))
        else:
            flash("Invalid root password. Access denied.", "error")
            
            db.session.add(SystemLog(level="CRITICAL", event="Failed Root Elevation", details=f"User {current_user.username} failed root auth."))
            db.session.commit()
            
            config = AlertConfig.query.first()
            if config.notification_settings.get('alert_auth_enabled', True):
                from utils.email_templates import AUTH_TEMPLATE, build_email_html
                from utils.email_alert import send_watchdog_alert
                
                subj_prefix = getattr(config, 'email_subject_prefix', '[ROKY Watchdog] ')
                subj = f"{subj_prefix}\U0001f510 HIGH: Failed Root Authentication"
                timestamp = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")
                
                body = (AUTH_TEMPLATE
                        .replace("{timestamp}", timestamp)
                        .replace("{service}", "Root/Admin Elevation")
                        .replace("{user_ip}", request.remote_addr or "Unknown IP")
                        .replace("{status}", "Failed Attempt (Logged)")
                        .replace("{details}", "Invalid root password provided."))
                        
                html_body = build_email_html(body, config, alert_type='auth')
                logo_name = getattr(config, 'email_logo', 'roky_avatar.png')
                send_watchdog_alert(subj, html_body, logo_filename=logo_name)

    return render_template("auth/root_login.html", next_url=request.args.get("next"))

@auth_bp.route("/signup", methods=["GET", "POST"])
def signup():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard.index"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")

        if not username or not email or not password:
            flash("All fields are required", "error")
        elif password != confirm:
            flash("Passwords do not match", "error")
        elif len(password) < 6:
            flash("Password must be at least 6 characters", "error")
        elif User.query.filter_by(username=username).first():
            flash("Username already exists", "error")
        elif User.query.filter_by(email=email).first():
            flash("Email already registered", "error")
        else:
            user = User(username=username, email=email)
            user.set_password(password)
            db.session.add(user)
            db.session.add(SystemLog(level="SUCCESS", event="User Signup", details=f"New user {username} registered."))
            db.session.commit()
            flash("Account created successfully! Please login.", "success")
            return redirect(url_for("auth.login"))

    return render_template("signup.html")

@auth_bp.route("/logout")
@login_required
def logout():
    # Clear custom session data
    for key in ['roky_root_authenticated', 'pending_user_id', 'login_otp', 'login_otp_expiry', 'chat_history']:
        session.pop(key, None)
    
    # Let Flask-Login safely handle session cleanup and remember-me cookie deletion
    logout_user()
    return redirect(url_for("auth.login"))

@auth_bp.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard.index"))

    if request.method == "POST":
        email = request.form.get("email", "").strip()
        if not email:
            flash("Please enter your registered email address.", "error")
            return render_template("forgot_password.html")

        user = User.query.filter(User.email.ilike(email)).first()
        if user:
            from itsdangerous import URLSafeTimedSerializer
            serializer = URLSafeTimedSerializer(current_app.config['SECRET_KEY'])
            token = serializer.dumps(user.email, salt='password-reset-salt')
            reset_link = url_for('auth.confirm_reset_token', token=token, _external=True)
            
            # Send the email via SMTP manually without standard templates
            try:
                print(f"[*] Password Reset Link generated: {reset_link}")
                
                import smtplib
                from email.mime.text import MIMEText
                
                msg_body = f"We received a request to reset your password on ROKY-IDPS.\nPlease click the link below to update your credentials:\n\n{reset_link}\n\nThis link is valid for 15 minutes.\n"
                msg = MIMEText(msg_body, 'plain', 'us-ascii')
                msg['Subject'] = "[ROKY Watchdog] Password Reset Request"
                msg['From'] = current_app.config.get('SMTP_SENDER', 'noreply@roky-idps.ai')
                msg['To'] = email
                
                host = current_app.config.get('SMTP_HOST', '127.0.0.1')
                port = int(current_app.config.get('SMTP_PORT', 1025))
                user_smtp = current_app.config.get('SMTP_USER', '')
                pwd_smtp = current_app.config.get('SMTP_PASS', '')
                use_tls = current_app.config.get('SMTP_USE_TLS', False)
                
                if use_tls:
                    with smtplib.SMTP(host, port, timeout=10) as server:
                        server.ehlo()
                        server.starttls()
                        server.ehlo()
                        if user_smtp and pwd_smtp:
                            server.login(user_smtp, pwd_smtp)
                        server.sendmail(msg['From'], [email], msg.as_string())
                else:
                    with smtplib.SMTP(host, port, timeout=5) as server:
                        if user_smtp and pwd_smtp:
                            try:
                                server.login(user_smtp, pwd_smtp)
                            except:
                                pass
                        server.sendmail(msg['From'], [email], msg.as_string())
                    
                flash("Reset link sent to your email.", "success")
                return redirect(url_for("auth.login"))
            except Exception as e:
                print(f"[*] SMTP Error: {e}")
                flash("SMTP is offline. We have generated your secure reset link below.", "warning")
                return render_template("forgot_password.html", reset_link=reset_link)
        else:
            flash("Invalid email address.", "error")

    return render_template("forgot_password.html")

@auth_bp.route("/reset-password/confirm/<token>", methods=["GET", "POST"])
def confirm_reset_token(token):
    if current_user.is_authenticated:
        return redirect(url_for("dashboard.index"))

    from itsdangerous import URLSafeTimedSerializer
    serializer = URLSafeTimedSerializer(current_app.config['SECRET_KEY'])
    try:
        email = serializer.loads(token, salt='password-reset-salt', max_age=900)
    except Exception:
        flash("The password reset link is invalid or has expired.", "error")
        return redirect(url_for("auth.login"))

    if request.method == "POST":
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")

        if not password or not confirm:
            flash("All fields are required", "error")
        elif password != confirm:
            flash("Passwords do not match", "error")
        elif len(password) < 6:
            flash("Password must be at least 6 characters", "error")
        else:
            user = User.query.filter(User.email.ilike(email)).first()
            if user:
                user.set_password(password)
                db.session.commit()
                flash("Your password has been successfully reset! Please login.", "success")
                return redirect(url_for("auth.login"))
            else:
                flash("No account registered with this email address.", "error")

    return render_template("reset_password_confirm.html", token=token)
