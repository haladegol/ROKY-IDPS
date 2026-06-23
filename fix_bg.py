import os, re

for root, dirs, files in os.walk('templates'):
    for f in files:
        if f.endswith('.html'):
            path = os.path.join(root, f)
            with open(path, encoding='utf-8', errors='ignore') as file:
                content = file.read()
            original = content
            
            content = re.sub(r'background:\s*rgba\(9,\s*20,\s*19,\s*[0-9.]+\)', 'background: var(--bg-glass)', content)
            content = re.sub(r'background:\s*rgba\(0,\s*0,\s*0,\s*[0-9.]+\)', 'background: var(--bg-secondary)', content)
            content = re.sub(r'background:\s*#000\s*;?', 'background: var(--bg-secondary);', content)
            content = re.sub(r'background:\s*radial-gradient\(circle, rgba\(64,\s*138,\s*113,\s*0.05\) 0%, rgba\(9,\s*20,\s*19,\s*1\) 100%\)', 'background: var(--bg-secondary)', content)
            
            if original != content:
                with open(path, 'w', encoding='utf-8') as file:
                    file.write(content)

print('[OK] Replaced hardcoded dark backgrounds with theme variables')