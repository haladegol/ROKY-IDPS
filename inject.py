import os

templates_dir = r"c:\Users\asus\Downloads\roky2\templates"
include_str = "{% include 'components/cvss_severity_cards.html' %}"

count = 0
for root, dirs, files in os.walk(templates_dir):
    for f in files:
        if not f.endswith(".html"): continue
        if "base" in f or "login" in f or "signup" in f or "account" in f or "upload" in f or "logs.html" in f or "system_logs" in f or "cvss_severity_cards" in f or "components" in root: continue
        
        path = os.path.join(root, f)
        with open(path, "r", encoding="utf-8") as file:
            content = file.read()
            
        if include_str in content:
            continue
            
        if "{% block content %}" in content:
            content = content.replace("{% block content %}", "{% block content %}\n" + include_str + "\n")
            with open(path, "w", encoding="utf-8") as file:
                file.write(content)
            print(f"Injected into {f}")
            count += 1
            
print(f"Total injected: {count}")
