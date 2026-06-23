with open('routes/auth.py', 'r', encoding='utf-8') as f:
    content = f.read()

# 1. Successful Login
old_login = '''                html_body = build_email_html(body, config, alert_type='login')
                logo_name = getattr(config, 'email_logo', 'roky_avatar.png')
                send_watchdog_alert(subj, html_body, logo_filename=logo_name)

            flash("Authentication successful. Welcome!", "success")'''
new_login = '''                html_body = build_email_html(body, config, alert_type='login')
                logo_name = getattr(config, 'email_logo', 'roky_avatar.png')
                send_watchdog_alert(subj, html_body, logo_filename=logo_name)

            if getattr(config, 'roky_login_enabled', True):
                flash(f"ROKY: User {user.username} successfully authenticated and accessed the dashboard.", "roky")

            flash("Authentication successful. Welcome!", "success")'''

if old_login in content: content = content.replace(old_login, new_login)

# 2. Brute Force Fail
old_bf = '''                        html_body = build_email_html(body, config, alert_type='auth')
                        logo_name = getattr(config, 'email_logo', 'roky_avatar.png')
                        send_watchdog_alert(subj, html_body, logo_filename=logo_name)
                else:'''
new_bf = '''                        html_body = build_email_html(body, config, alert_type='auth')
                        logo_name = getattr(config, 'email_logo', 'roky_avatar.png')
                        send_watchdog_alert(subj, html_body, logo_filename=logo_name)
                        
                    if getattr(config, 'roky_auth_enabled', True):
                        flash(f"ROKY: [HIGH ALERT] User {username} locked out (Brute Force detected).", "roky")
                else:'''

if old_bf in content: content = content.replace(old_bf, new_bf)

# 3. Root Elevation Fail
old_rf = '''                        html_body = build_email_html(body, config, alert_type='auth')
                logo_name = getattr(config, 'email_logo', 'roky_avatar.png')
                send_watchdog_alert(subj, html_body, logo_filename=logo_name)

    return render_template("auth/root_login.html"'''
new_rf = '''                        html_body = build_email_html(body, config, alert_type='auth')
                logo_name = getattr(config, 'email_logo', 'roky_avatar.png')
                send_watchdog_alert(subj, html_body, logo_filename=logo_name)
                
            if getattr(config, 'roky_auth_enabled', True):
                flash(f"ROKY: [HIGH ALERT] Failed root authentication attempt.", "roky")

    return render_template("auth/root_login.html"'''

if old_rf in content: content = content.replace(old_rf, new_rf)

# 4. Root Elevation Success (Already flashes "ROKY: Perimeter secured. Welcome to Root Access.", "roky")
old_rs = '''        if password == current_app.config.get("ROKY_ROOT_PASSWORD", "roky_root_secure_2026"):
            session["roky_root_authenticated"] = True
            flash("ROKY: Perimeter secured. Welcome to Root Access.", "roky")'''
new_rs = '''        if password == current_app.config.get("ROKY_ROOT_PASSWORD", "roky_root_secure_2026"):
            session["roky_root_authenticated"] = True
            config = AlertConfig.query.first()
            if getattr(config, 'roky_root_login_enabled', True):
                flash("ROKY: Perimeter secured. Welcome to Root Access.", "roky")'''

if old_rs in content: content = content.replace(old_rs, new_rs)

with open('routes/auth.py', 'w', encoding='utf-8') as f:
    f.write(content)

print('Updated auth.py')
