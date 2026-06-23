import re

with open('templates/settings.html', 'r', encoding='utf-8') as f:
    content = f.read()

patterns_to_remove = [
    r'<!-- Intrusion -->\s*<div[^>]*>.*?</div>',
    r'<!-- Malware -->\s*<div[^>]*>.*?</div>',
    r'<!-- Policy -->\s*<div[^>]*>.*?</div>',
    r'<!-- Anomaly -->\s*<div[^>]*>.*?</div>',
    r'<!-- Action -->\s*<div[^>]*>.*?</div>',
    r'<!-- Health -->\s*<div[^>]*>.*?</div>'
]

for p in patterns_to_remove:
    content = re.sub(p, '', content, flags=re.DOTALL)

with open('templates/settings.html', 'w', encoding='utf-8') as f:
    f.write(content)
