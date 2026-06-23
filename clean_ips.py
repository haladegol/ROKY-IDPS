import re

with open('utils/ips_engine.py', 'r', encoding='utf-8') as f:
    content = f.read()

# Remove imports related to emails
content = re.sub(r'from utils\.email_alert import send_watchdog_alert\n?', '', content)
content = re.sub(r'from utils\.email_templates import [^\n]+\n?', '', content)

# Remove the email alert sending logic from ips_engine.py
# The block starts at `send_alert = False` and ends after `send_watchdog_alert`
# Because it varies, let's just find and replace the block.
# Actually, it's safer to just remove `if send_alert: ... send_watchdog_alert(...)`

# We can find `send_alert = False` and remove it.
content = content.replace('send_alert = False', '')
content = re.sub(r'send_alert = True', '', content)
content = re.sub(r'alert_type = \'[^\']+\'', '', content)
content = re.sub(r'body = \([A-Z_]+_TEMPLATE[^)]+\)', '', content)
content = re.sub(r'body = build_email_html[^\n]+', '', content)
content = re.sub(r'logo_name = getattr[^\n]+', '', content)
content = re.sub(r'send_watchdog_alert[^\n]+', '', content)
content = re.sub(r'subj = [^\n]+', '', content)

with open('utils/ips_engine.py', 'w', encoding='utf-8') as f:
    f.write(content)

