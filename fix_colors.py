import os, re
for root, dirs, files in os.walk('templates'):
    for f in files:
        if f.endswith('.html'):
            path = os.path.join(root, f)
            with open(path, encoding='utf-8', errors='ignore') as file:
                content = file.read()
            if '#e2e8f0' in content.lower() or '#f8fafc' in content.lower() or '#f1f5f9' in content.lower():
                content = re.sub(r'color:\s*#e2e8f0\s*;?', 'color: var(--text-primary);', content, flags=re.IGNORECASE)
                content = re.sub(r'color:\s*#f8fafc\s*;?', 'color: var(--text-primary);', content, flags=re.IGNORECASE)
                content = re.sub(r'color:\s*#f1f5f9\s*;?', 'color: var(--text-primary);', content, flags=re.IGNORECASE)
                content = re.sub(r"'#e2e8f0'", "getComputedStyle(document.body).regPropertyValue('--text-muted').trim()", content, flags=re.IGNORECASE)
                content = re.sub(r"'#f8fafc'", "getComputedStyle(document.body).getPropertyValue('--text-muted').trim()", content, flags=re.IGNORECASE)
                content = re.sub(r"'#f1f5f9'", "getComputedStyle(document.body).getPropertyValue('--text-muted').trim()", content, flags=re.IGNORECASE)
                with open(path, 'w', encoding='utf-8') as file:
                    file.write(content)
print('[OK] Fixed slate colors in HTML files')