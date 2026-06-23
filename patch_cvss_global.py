"""
ROKY CVSS v3.1 Color Standard — Global Sync Patch
Applies to ALL templates and the global CSS.

Standard:
  Critical (9.0-10.0): Red     #ff3b3b
  High     (7.0-8.9):  Orange  #ff922b
  Medium   (4.0-6.9):  Yellow  #ffd43b
  Low      (0.1-3.9):  Green   #40c571
  Info/None (0.0):     Gray    #c8d6e5
"""

import re, os

BASE = r"C:\Users\asus\Downloads\roky2"

# ─────────────────────────────────────────────────────────────────
# 1. GLOBAL CSS  (style.css)
# ─────────────────────────────────────────────────────────────────
css_path = os.path.join(BASE, "static", "css", "style.css")
css = open(css_path, encoding="utf-8").read()

# timeline dots
css = re.sub(
    r"\.timeline-dot\.critical \{.*?box-shadow:.*?\}",
    ".timeline-dot.critical {\n    background: #ff3b3b;\n    border-color: rgba(255, 59, 59, 0.3);\n    box-shadow: 0 0 8px rgba(255, 59, 59, 0.5);\n}",
    css, flags=re.DOTALL
)
css = re.sub(
    r"\.timeline-dot\.high \{.*?\}",
    ".timeline-dot.high {\n    background: #ff922b;\n    border-color: rgba(255, 146, 43, 0.3);\n}",
    css, flags=re.DOTALL
)
css = re.sub(
    r"\.timeline-dot\.medium \{.*?\}",
    ".timeline-dot.medium {\n    background: #ffd43b;\n    border-color: rgba(255, 212, 59, 0.3);\n}",
    css, flags=re.DOTALL
)
css = re.sub(
    r"\.timeline-dot\.low \{.*?\}",
    ".timeline-dot.low {\n    background: #40c571;\n    border-color: rgba(64, 197, 113, 0.3);\n}",
    css, flags=re.DOTALL
)

open(css_path, "w", encoding="utf-8").write(css)
print("✓ style.css patched")


# ─────────────────────────────────────────────────────────────────
# 2. threats.html  — fix JS COLORS + sevColors map
# ─────────────────────────────────────────────────────────────────
threats_path = os.path.join(BASE, "templates", "threats.html")
t = open(threats_path, encoding="utf-8").read()

# Replace the old COLORS block  (line 324)
t = re.sub(
    r"red: '#ff6b6b', purple: '#a29bfe', orange: '#ffa94d', yellow: '#ffd43b',",
    "red: '#ff3b3b', orange: '#ff922b', yellow: '#ffd43b', green: '#40c571', gray: '#c8d6e5', purple: '#a29bfe',",
    t
)
# Replace sevColors map
t = re.sub(
    r"const sevColors\s*=\s*\{.*?critical: COLORS\.red.*?\};",
    "const sevColors = {info:COLORS.gray, low:COLORS.green, medium:COLORS.yellow, high:COLORS.orange, critical:COLORS.red};",
    t, flags=re.DOTALL
)
# Also catch single-line version  info:COLORS.blue,low:COLORS.green,...
t = re.sub(
    r"const sevColors\s*=\s*\{info:\s*COLORS\.\w+,\s*low:\s*COLORS\.\w+,\s*medium:\s*COLORS\.\w+,\s*high:\s*COLORS\.\w+,\s*critical:\s*COLORS\.\w+\s*\}",
    "const sevColors = {info:COLORS.gray, low:COLORS.green, medium:COLORS.yellow, high:COLORS.orange, critical:COLORS.red}",
    t
)

open(threats_path, "w", encoding="utf-8").write(t)
print("✓ threats.html patched")


# ─────────────────────────────────────────────────────────────────
# 3. live_monitor.html  — fix inline CSS + JS severity colors
# ─────────────────────────────────────────────────────────────────
lm_path = os.path.join(BASE, "templates", "live_monitor.html")
lm = open(lm_path, encoding="utf-8").read()

# fix .atag.cvss-* inline styles
lm = re.sub(r"\.atag\.cvss-h\{background:rgba\(255,169,77,0\.1\);color:#ffa94d;\}", 
            ".atag.cvss-h{background:rgba(255,146,43,0.12);color:#ff922b;border:1px solid rgba(255,146,43,0.25);}", lm)
lm = re.sub(r"\.atag\.cvss-h\{.*?color:#ffa94d.*?\}", 
            ".atag.cvss-h{background:rgba(255,146,43,0.12);color:#ff922b;}", lm)

# Fix the full .atag.cvss-* block  lines 27-31
OLD_ATAGS = """.atag.cvss-c{background:rgba(255,68,68,0.1);color:#ff4444;}
.atag.cvss-h{background:rgba(255,169,77,0.1);color:#ffa94d;}
.atag.cvss-m{background:rgba(249,202,36,0.1);color:#f9ca24;}
.atag.cvss-l{background:rgba(64,197,113,0.1);color:#40c571;}
.atag.cvss-i{background:rgba(162,155,254,0.1);color:#a29bfe;}"""
NEW_ATAGS = """.atag.cvss-c{background:rgba(255,59,59,0.12);color:#ff3b3b;border:1px solid rgba(255,59,59,0.25);}
.atag.cvss-h{background:rgba(255,146,43,0.12);color:#ff922b;border:1px solid rgba(255,146,43,0.25);}
.atag.cvss-m{background:rgba(255,212,59,0.12);color:#ffd43b;border:1px solid rgba(255,212,59,0.25);}
.atag.cvss-l{background:rgba(64,197,113,0.12);color:#40c571;border:1px solid rgba(64,197,113,0.25);}
.atag.cvss-i{background:rgba(200,214,229,0.1);color:#c8d6e5;border:1px solid rgba(200,214,229,0.2);}"""
if OLD_ATAGS in lm:
    lm = lm.replace(OLD_ATAGS, NEW_ATAGS)
else:
    # Try regex fallback
    lm = re.sub(r"\.atag\.cvss-c\{.*?\}.*?\.atag\.cvss-i\{.*?\}", NEW_ATAGS.replace('\n', ' '), lm, flags=re.DOTALL)

# fix alert-row border-left colors
lm = lm.replace(".alert-row.sev-critical{border-left-color:#ff4444;}", ".alert-row.sev-critical{border-left-color:#ff3b3b;}")
lm = lm.replace(".alert-row.sev-high{border-left-color:#ffa94d;}", ".alert-row.sev-high{border-left-color:#ff922b;}")
lm = lm.replace(".alert-row.sev-medium{border-left-color:#f9ca24;}", ".alert-row.sev-medium{border-left-color:#ffd43b;}")
lm = lm.replace(".alert-row.sev-info{border-left-color:#a29bfe;}", ".alert-row.sev-info{border-left-color:#c8d6e5;}")

# fix severity stat cards (High card border+color uses #ffa94d → #ff922b)
lm = lm.replace("border-left:3px solid #ffa94d;", "border-left:3px solid #ff922b;")
lm = lm.replace("background:rgba(255,169,77,0.12);color:#ffa94d;", "background:rgba(255,146,43,0.12);color:#ff922b;")
lm = lm.replace('id="cntHigh" style="color:#ffa94d;"', 'id="cntHigh" style="color:#ff922b;"')
lm = lm.replace('color:#ffa94d;">CVSS 7.0', 'color:#ff922b;">CVSS 7.0')
# Medium stat card  #f9ca24 → #ffd43b
lm = lm.replace("border-left:3px solid #f9ca24;", "border-left:3px solid #ffd43b;")
lm = lm.replace("background:rgba(249,202,36,0.12);color:#f9ca24;", "background:rgba(255,212,59,0.12);color:#ffd43b;")
lm = lm.replace('id="cntMed" style="color:#f9ca24;"', 'id="cntMed" style="color:#ffd43b;"')
lm = lm.replace('color:#f9ca24;">CVSS 4.0', 'color:#ffd43b;">CVSS 4.0')
# Critical card  #ff4444 → #ff3b3b
lm = lm.replace("border-left:3px solid #ff4444;", "border-left:3px solid #ff3b3b;")
lm = lm.replace("background:rgba(255,68,68,0.12);color:#ff4444;", "background:rgba(255,59,59,0.12);color:#ff3b3b;")
lm = lm.replace('id="cntCrit" style="color:#ff4444;"', 'id="cntCrit" style="color:#ff3b3b;"')
lm = lm.replace('color:#ff4444;">CVSS 9.0', 'color:#ff3b3b;">CVSS 9.0')
# Info  #a29bfe → #c8d6e5
lm = lm.replace("border-left:3px solid #a29bfe;", "border-left:3px solid #c8d6e5;")
lm = lm.replace("background:rgba(162,155,254,0.12);color:#a29bfe;", "background:rgba(200,214,229,0.1);color:#c8d6e5;")
lm = lm.replace('id="cntInfo" style="color:#a29bfe;"', 'id="cntInfo" style="color:#c8d6e5;"')
lm = lm.replace('color:#a29bfe;">CVSS 0.0', 'color:#c8d6e5;">CVSS 0.0')
# JS engine color (bypass/warning context) — #ffa94d stays as warning orange (not severity-related), only paused dot
# but High severity references: replace remaining ffa94d that are for sev-high context
lm = lm.replace("dot.style.background = paused?'#ffa94d':'#40c571';", "dot.style.background = paused?'#ff922b':'#40c571';")
lm = lm.replace("dot.style.boxShadow  = paused?'0 0 7px #ffa94d':'0 0 7px #40c571';", "dot.style.boxShadow  = paused?'0 0 7px #ff922b':'0 0 7px #40c571';")

open(lm_path, "w", encoding="utf-8").write(lm)
print("✓ live_monitor.html patched")


# ─────────────────────────────────────────────────────────────────
# 4. admin/stage2.html  — fix JS sevColors
# ─────────────────────────────────────────────────────────────────
st2_path = os.path.join(BASE, "templates", "admin", "stage2.html")
if os.path.exists(st2_path):
    st2 = open(st2_path, encoding="utf-8").read()
    # const sevColors = {info:C.b,low:C.g,medium:C.o,high:C.pk,critical:C.r};
    # First fix the COLORS object to have correct cvss colors
    # Replace old mappings:  C.pk for high and C.o for medium
    st2 = re.sub(
        r"const sevColors\s*=\s*\{info:C\.\w+,low:C\.\w+,medium:C\.\w+,high:C\.\w+,critical:C\.\w+\};",
        "const sevColors = {info:'#c8d6e5',low:'#40c571',medium:'#ffd43b',high:'#ff922b',critical:'#ff3b3b'};",
        st2
    )
    # Also patch the standalone array version
    st2 = re.sub(
        r"const sevColors\s*=\s*\[C\.\w+,C\.\w+,C\.\w+,C\.\w+,C\.\w+\];",
        "const sevColors = ['#c8d6e5','#40c571','#ffd43b','#ff922b','#ff3b3b'];",
        st2
    )
    # Patch inline severity-badge medium style that uses ffa94d
    st2 = re.sub(r"background:rgba\(255,169,77,0\.15\);color[^;]+;", 
                 "background:rgba(255,212,59,0.12);color:#ffd43b;border:1px solid rgba(255,212,59,0.3);", st2)
    open(st2_path, "w", encoding="utf-8").write(st2)
    print("✓ admin/stage2.html patched")


# ─────────────────────────────────────────────────────────────────
# 5. Scan ALL remaining .html files for severity color references
#    and apply systematic replacements
# ─────────────────────────────────────────────────────────────────

# These replacements are "safe" — they only touch color codes used 
# for severity levels, not generic orange/yellow usage.
SEV_REPLACEMENTS = [
    # severity-badge specific: old pink for high
    (r'(class=["\']severity-badge high["\'][^>]*style=["\'][^"\']*?)#f783ac', r'\1#ff922b'),
    (r'(class=["\']severity-badge high["\'][^>]*style=["\'][^"\']*?)rgba\(247,\s*131,\s*172', r'\1rgba(255,146,43'),
    # severity badge inline color classes mapped incorrectly
    (r'color:\s*#ffa94d.*?high', ''),  # only if adjacent to 'high'
]

# General replacements for ALL html templates
GLOBAL_HTML_REPLACEMENTS = [
    # severity-badge high uses pink  → orange
    ('class="severity-badge high"', 'class="severity-badge high"'),  # CSS handles it now
    # JS sevColors maps: pink for high 
    ("high: COLORS.pink", "high: COLORS.orange"),
    ("high:COLORS.pink", "high:COLORS.orange"),
    ("'high': COLORS.pink", "'high': COLORS.orange"),
    ("\"high\": COLORS.pink", "\"high\": COLORS.orange"),
    # Ensure medium uses yellow not orange
    ("medium: COLORS.orange", "medium: COLORS.yellow"),
    ("medium:COLORS.orange", "medium:COLORS.yellow"),
]

templates_dir = os.path.join(BASE, "templates")
patched_files = []
for root, dirs, files in os.walk(templates_dir):
    for fname in files:
        if not fname.endswith(".html"):
            continue
        fpath = os.path.join(root, fname)
        content = open(fpath, encoding="utf-8").read()
        original = content
        for old, new in GLOBAL_HTML_REPLACEMENTS:
            content = content.replace(old, new)
        if content != original:
            open(fpath, "w", encoding="utf-8").write(content)
            patched_files.append(fname)

if patched_files:
    print(f"✓ Global replacements applied to: {', '.join(patched_files)}")
else:
    print("✓ No additional global replacements needed in other templates")


# ─────────────────────────────────────────────────────────────────
# 6. results.html — check for any severity chart JS
# ─────────────────────────────────────────────────────────────────
results_path = os.path.join(BASE, "templates", "results.html")
r = open(results_path, encoding="utf-8").read()
r_orig = r
r = r.replace("'HIGH': COLORS.pink", "'HIGH': COLORS.orange")
r = r.replace("'MEDIUM': COLORS.orange", "'MEDIUM': COLORS.yellow")
r = re.sub(r"high.*?'#f783ac'", "high: '#ff922b'", r)
r = re.sub(r"medium.*?'#ffa94d'", "medium: '#ffd43b'", r)
if r != r_orig:
    open(results_path, "w", encoding="utf-8").write(r)
    print("✓ results.html patched")
else:
    print("✓ results.html — no changes needed")


print("\n✅ All severity colors synced to CVSS v3.1 standard across all ROKY pages!")
print("   Critical: #ff3b3b (Red)")
print("   High:     #ff922b (Orange)")
print("   Medium:   #ffd43b (Yellow)")
print("   Low:      #40c571 (Green)")
print("   Info:     #c8d6e5 (Gray)")
