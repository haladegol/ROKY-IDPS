import os
import re

routes_dir = "routes"
patterns = [
    r"AttackLog\.attack_category",
    r"attack_category",
    r"category_distribution",
    r"results_json",
]

print("Searching routes for category calculations or AttackLog aggregations...")
for f in os.listdir(routes_dir):
    if f.endswith(".py"):
        path = os.path.join(routes_dir, f)
        try:
            content = open(path, encoding="utf-8").read()
            found = []
            for i, line in enumerate(content.splitlines(), 1):
                if any(re.search(pat, line) for pat in patterns):
                    found.append((i, line.strip()))
            if found:
                print(f"\n=== {f} ===")
                for idx, l in found:
                    print(f"  Line {idx}: {l[:120]}")
        except Exception as e:
            print(f"Error reading {path}: {e}")
