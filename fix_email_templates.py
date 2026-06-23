import re

with open('utils/email_templates.py', 'r', encoding='utf-8') as f:
    content = f.read()

content = content.replace('def build_email_html(body, config=None):', 'def build_email_html(body, config=None, alert_type=None):')

injection_code = """    # Custom Headers Injection
    if '{alert_header_block}' in body and alert_type:
        defaults = {
            'auth': ('🔐 [HIGH] Failed Authentication Event', 'A user failed to authenticate properly, indicating potential brute-force.'),
            'login': ('✅ [INFO] Successful Login Event', 'A user has successfully authenticated and accessed the dashboard.'),
            'dblogin': ('✅ [INFO] Database Access Event', 'A user has successfully authenticated and established a connection.'),
            'rootlogin': ('⚠️ [WARNING] ROKY Root Elevation Event', 'An administrator has successfully authenticated and elevated privileges.')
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
        
        header_html = f'<p style="font-size: 1.2rem; font-weight: bold; border-bottom: 2px solid {accent_color}; padding-bottom: 10px; color: {accent_color}; margin-top: 0;">{title}</p>\\n<p>{desc}</p>'
        body = body.replace('{alert_header_block}', header_html)
"""

content = content.replace('    return f"""', injection_code + '    return f"""')

with open('utils/email_templates.py', 'w', encoding='utf-8') as f:
    f.write(content)
