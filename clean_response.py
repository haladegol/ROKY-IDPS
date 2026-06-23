import re

with open('routes/response.py', 'r', encoding='utf-8') as f:
    content = f.read()

# Remove imports
content = re.sub(r'from utils\.email_alert import send_watchdog_alert\n?', '', content)
content = re.sub(r'from utils\.email_templates import [^\n]+\n?', '', content)

# Remove the action logic
# We can just remove the whole block. It starts with `# Send Action Alert Email`
content = re.sub(r'# Send Action Alert Email.*?send_watchdog_alert\([^)]+\)', '', content, flags=re.DOTALL)

with open('routes/response.py', 'w', encoding='utf-8') as f:
    f.write(content)
