import os

BASE_HTML = r"c:\Users\asus\Downloads\roky2\templates\base.html"

with open(BASE_HTML, 'r', encoding='utf-8') as f:
    content = f.read()

# Fix Upload & Analyze active state
content = content.replace(
    r"{% if request.endpoint and 'analysis' in request.endpoint %}active{% endif %}",
    r"{% if request.endpoint == 'analysis.upload_page' %}active{% endif %}"
)

# Fix Attack Logs active state
content = content.replace(
    r"""<a href="{{ url_for('analysis.attack_logs') }}" class="nav-item" id="nav-logs">""",
    r"""<a href="{{ url_for('analysis.attack_logs') }}" class="nav-item {% if request.endpoint == 'analysis.attack_logs' %}active{% endif %}" id="nav-logs">"""
)

with open(BASE_HTML, 'w', encoding='utf-8') as f:
    f.write(content)

print("Patched base.html nav active states!")
