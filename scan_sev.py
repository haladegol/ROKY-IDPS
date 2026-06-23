import os
import re

templates_dir = r'C:\Users\asus\Downloads\roky2\templates'

for root, dirs, files in os.walk(templates_dir):
    for f in files:
        if not f.endswith('.html'):
            continue
        path = os.path.join(root, f)
        try:
            content = open(path, encoding='utf-8').read()
            lines = content.split('\n')
            for i, line in enumerate(lines, 1):
                lower = line.lower()
                # JS color objects with severity keys
                if re.search(r'(critical|high|medium|low|info)\s*:\s*["\'](#|rgba|rgb)', line, re.IGNORECASE):
                    print(f'{f}:{i}: {line.strip()[:120]}')
                # severity badge class with wrong colors  
                elif 'severity' in lower and ('f783ac' in line or 'ffa94d' in line or 'pink' in lower):
                    print(f'{f}:{i}: {line.strip()[:120]}')
                # Any JS sevColors/sevColor assignments
                elif re.search(r'sevColors?\s*=|sevColorForLabel|COLORS\.pink.*sev|COLORS\.orange.*sev', line):
                    print(f'{f}:{i}: {line.strip()[:120]}')
        except Exception as e:
            pass

print('Done scanning.')
