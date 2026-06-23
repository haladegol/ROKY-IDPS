import os
import re

templates_dir = "templates"
# Colors to look for in templates
legacy_colors = {
    "#ff6b6b": "Should be #ff3b3b (Critical/Red)",
    "#ffa94d": "Should be #ff922b (High/Orange)",
    "#408a71": "Should be #40c571 (Low/Green)",
    "#51cf66": "Should be #40c571 (Low/Green)",
    "#ffe3e3": "Print Critical background check",
    "#ffdeeb": "Print High background check",
    "#fff4e6": "Print Medium background check",
    "#eebefa": "Print Low background check",
    "#e7f5ff": "Print Info background check",
}

print("Searching for legacy / non-standard colors in templates...")
for root, dirs, files in os.walk(templates_dir):
    for f in files:
        if f.endswith(".html"):
            path = os.path.join(root, f)
            try:
                content = open(path, encoding="utf-8").read()
                for i, line in enumerate(content.splitlines(), 1):
                    lower = line.lower()
                    for color, desc in legacy_colors.items():
                        if color in lower and ("severity" in lower or "badge" in lower or "color" in lower or "sevcolors" in lower or "bg" in lower or "chart" in lower):
                            print(f"{os.path.relpath(path, templates_dir)}:{i}: found {color} ({desc}) -> {line.strip()[:100]}")
            except Exception as e:
                pass
print("Search complete.")
