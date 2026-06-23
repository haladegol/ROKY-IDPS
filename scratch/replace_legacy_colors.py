import os

templates_dir = "templates"

replacements = [
    # Red (#ff6b6b -> #ff3b3b)
    ("#ff6b6b", "#ff3b3b"),
    ("rgba(255,107,107", "rgba(255,59,59"),
    ("rgba(255, 107, 107", "rgba(255, 59, 59"),
    # Orange (#ffa94d -> #ff922b)
    ("#ffa94d", "#ff922b"),
    ("rgba(255,169,77", "rgba(255,146,43"),
    ("rgba(255, 169, 77", "rgba(255, 146, 43"),
    # Green (#408A71 -> #40c571)
    ("#408A71", "#40c571"),
    ("#408a71", "#40c571"),
    ("rgba(64,138,113", "rgba(64,197,113"),
    ("rgba(64, 138, 113", "rgba(64, 197, 113"),
]

# Specifically target exact JS "const C = ..." definitions in stage pages
c_def_old = "const C = {g:'#408A71',gl:'#B0E4CC',r:'#ff6b6b',p:'#a29bfe',o:'#ffa94d',y:'#ffd43b',pk:'#f783ac',b:'#74c0fc',bg:'#091413'};"
c_def_new = "const C = {g:'#40c571',gl:'#B0E4CC',r:'#ff3b3b',p:'#a29bfe',o:'#ff922b',y:'#ffd43b',pk:'#f783ac',b:'#74c0fc',bg:'#091413'};"

c_def_old_short = "const C = {g:'#408A71',gl:'#B0E4CC',r:'#ff6b6b',b:'#74c0fc',bg:'#091413'};"
c_def_new_short = "const C = {g:'#40c571',gl:'#B0E4CC',r:'#ff3b3b',b:'#74c0fc',bg:'#091413'};"

print("Running global severity color sync patch on all templates...")
patched_count = 0
for root, dirs, files in os.walk(templates_dir):
    for f in files:
        if f.endswith(".html"):
            path = os.path.join(root, f)
            try:
                content = open(path, encoding="utf-8").read()
                original = content
                
                # Replace exact definitions first
                content = content.replace(c_def_old, c_def_new)
                content = content.replace(c_def_old_short, c_def_new_short)
                
                # Apply each replacement pair
                for old, new in replacements:
                    content = content.replace(old, new)
                
                if content != original:
                    with open(path, "w", encoding="utf-8") as out:
                        out.write(content)
                    print(f"[OK] Patched {os.path.relpath(path, templates_dir)}")
                    patched_count += 1
            except Exception as e:
                print(f"[ERROR] Failed to patch {path}: {e}")

print(f"Sync complete. Patched {patched_count} files.")
