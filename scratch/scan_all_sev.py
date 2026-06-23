import os
import re

templates_dir = "templates"
patterns = [
    r"sevColors\s*=",
    r"sevLabels\s*=",
    r"critical\s*:\s*['\"]#",
    r"high\s*:\s*['\"]#",
    r"medium\s*:\s*['\"]#",
    r"low\s*:\s*['\"]#",
    r"info\s*:\s*['\"]#",
    r"red\s*:\s*['\"]#",
    r"orange\s*:\s*['\"]#",
    r"yellow\s*:\s*['\"]#",
    r"green\s*:\s*['\"]#",
    r"gray\s*:\s*['\"]#",
]

print("Scanning all HTML template files for severity-related color maps...")
found_any = False
for root, dirs, files in os.walk(templates_dir):
    for f in files:
        if f.endswith(".html"):
            path = os.path.join(root, f)
            try:
                content = open(path, encoding="utf-8").read()
                found = []
                for i, line in enumerate(content.splitlines(), 1):
                    if any(re.search(pat, line, re.IGNORECASE) for pat in patterns):
                        found.append((i, line.strip()))
                if found:
                    found_any = True
                    print(f"\n=== {os.path.relpath(path, templates_dir)} ===")
                    for idx, l in found:
                        print(f"  Line {idx}: {l[:150]}")
            except Exception as e:
                print(f"Error reading {path}: {e}")

if not found_any:
    print("No matching files found.")
