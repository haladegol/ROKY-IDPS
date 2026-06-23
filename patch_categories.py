"""
ROKY — Global Category Count Sync Patch
Patches all routes to use get_category_counts() from utils.stats
so every page shows the same numbers from the same source of truth.
"""
import re, os

BASE = r"C:\Users\asus\Downloads\roky2"

def patch(fname, old, new):
    path = os.path.join(BASE, fname)
    if not os.path.exists(path):
        print(f"SKIP (not found): {fname}")
        return
    content = open(path, encoding="utf-8").read()
    if old not in content:
        print(f"SKIP (pattern not found): {fname}")
        return
    content = content.replace(old, new)
    open(path, "w", encoding="utf-8").write(content)
    print(f"[OK] {fname}")


# ─────────────────────────────────────────────────────────────────
# 1. threats.py — replace DB-only category_stats query with shared fn
# ─────────────────────────────────────────────────────────────────
threats_path = os.path.join(BASE, "routes", "threats.py")
t = open(threats_path, encoding="utf-8").read()

# Add import if not present
if "get_category_counts" not in t:
    t = t.replace(
        "from models.database import",
        "from utils.stats import get_category_counts, CATEGORY_DISPLAY\nfrom models.database import"
    )

# Find where category_data is passed to render_template and replace with shared call
# Pattern: category_data={r.attack_category: r.count for r in category_stats},
t = re.sub(
    r"category_data=\{r\.attack_category: r\.count for r in category_stats\},",
    "category_data=get_category_counts(current_user.id),\n        category_display=CATEGORY_DISPLAY,",
    t
)

open(threats_path, "w", encoding="utf-8").write(t)
print("[OK] threats.py")


# ─────────────────────────────────────────────────────────────────
# 2. live_monitor.py — replace DB-based category_counts with shared fn
# ─────────────────────────────────────────────────────────────────
lm_path = os.path.join(BASE, "routes", "live_monitor.py")
lm = open(lm_path, encoding="utf-8").read()

if "get_category_counts" not in lm:
    lm = lm.replace(
        "from models.database import",
        "from utils.stats import get_category_counts\nfrom models.database import"
    )

# Replace the two places where category_counts is built from DB
OLD_CAT1 = """    category_counts = dict(
        db.session.query(AttackLog.attack_category, func.count(AttackLog.id))
        .filter_by(user_id=current_user.id)
        .filter(AttackLog.attack_category.isnot(None))
        .group_by(AttackLog.attack_category).all()
    )"""

NEW_CAT1 = "    category_counts = get_category_counts(current_user.id)"

if OLD_CAT1 in lm:
    lm = lm.replace(OLD_CAT1, NEW_CAT1)
    print("[OK] live_monitor.py  (DB block replaced)")
else:
    # Try replacing simpler DB block
    lm = re.sub(
        r"category_counts = dict\(\s*db\.session\.query\(AttackLog\.attack_category.*?\.all\(\)\)\s*\)",
        "category_counts = get_category_counts(current_user.id)",
        lm, flags=re.DOTALL
    )
    print("[OK] live_monitor.py  (regex replace)")

# Also replace the cat_dist block used when session data is available
OLD_CAT2 = """    cat_dist = summary.get("category_distribution", {})
    category_counts = {k.upper(): v for k, v in cat_dist.items()}
    category_counts["BENIGN"] = latest.normal_count"""

NEW_CAT2 = "    category_counts = get_category_counts(current_user.id)"

if OLD_CAT2 in lm:
    lm = lm.replace(OLD_CAT2, NEW_CAT2)
    print("[OK] live_monitor.py  (cat_dist block replaced)")

open(lm_path, "w", encoding="utf-8").write(lm)


# ─────────────────────────────────────────────────────────────────
# 3. api.py /attack-distribution endpoint — use shared fn
# ─────────────────────────────────────────────────────────────────
api_path = os.path.join(BASE, "routes", "api.py")
api = open(api_path, encoding="utf-8").read()

if "get_category_counts" not in api:
    api = api.replace(
        "from flask import Blueprint, jsonify, request",
        "from flask import Blueprint, jsonify, request\nfrom utils.stats import get_category_counts"
    )

# Replace the entire attack_distribution function body to use shared fn
OLD_DIST = '''@api_bp.route("/attack-distribution")
@login_required
def attack_distribution():
    """Attack category distribution — uses scaled actual flow counts from dataset."""
    # Get scale ratio from latest session: total_rows / sample_size
    latest = (
        AnalysisSession.query
        .filter_by(user_id=current_user.id, status="completed")
        .order_by(AnalysisSession.upload_time.desc())
        .first()
    )

    logs = (
        AttackLog.query
        .filter_by(user_id=current_user.id)
        .filter(AttackLog.attack_category.isnot(None))
        .filter(AttackLog.results_json.isnot(None))
        .all()
    )

    # Sum sampled flow counts per category from results_json
    sampled_totals = {}   # category -> sampled flow count
    sampled_grand  = 0
    for log in logs:
        try:
            rj = json.loads(log.results_json)
            cnt = rj.get("count", 0)
        except Exception:
            cnt = 0
        cat = log.attack_category
        sampled_totals[cat] = sampled_totals.get(cat, 0) + cnt
        sampled_grand += cnt

    # Scale to full dataset
    total_rows   = latest.total_flows   if latest else 0
    anomaly_rows = latest.anomaly_count if latest else 0
    scale = (anomaly_rows / sampled_grand) if sampled_grand > 0 else 1

    data = {cat: round(cnt * scale) for cat, cnt in sorted(sampled_totals.items(), key=lambda x: x[1], reverse=True)}
    return jsonify(data)'''

NEW_DIST = '''@api_bp.route("/attack-distribution")
@login_required
def attack_distribution():
    """Attack category distribution — single authoritative source (utils.stats)."""
    data = get_category_counts(current_user.id)
    # Sort by count descending
    data = dict(sorted(data.items(), key=lambda x: x[1], reverse=True))
    return jsonify(data)'''

if OLD_DIST in api:
    api = api.replace(OLD_DIST, NEW_DIST)
    print("[OK] api.py  (attack_distribution replaced)")
else:
    print("WARN api.py pattern not found — manual check needed")

open(api_path, "w", encoding="utf-8").write(api)


# ─────────────────────────────────────────────────────────────────
# 4. timeline_route.py — patch category_data passed to template
# ─────────────────────────────────────────────────────────────────
tl_path = os.path.join(BASE, "routes", "timeline_route.py")
if os.path.exists(tl_path):
    tl = open(tl_path, encoding="utf-8").read()
    if "get_category_counts" not in tl:
        tl = tl.replace(
            "from models.database import",
            "from utils.stats import get_category_counts\nfrom models.database import"
        )
    # Patch any category_data passed to template
    tl = re.sub(
        r"categories\s*=\s*\[.*?\.distinct\(\).*?\]",
        "categories = list(get_category_counts(current_user.id).keys())",
        tl, flags=re.DOTALL
    )
    open(tl_path, "w", encoding="utf-8").write(tl)
    print("[OK] timeline_route.py")


# ─────────────────────────────────────────────────────────────────
# 5. api.py /live-feed endpoint — sync category counts
# ─────────────────────────────────────────────────────────────────
api = open(api_path, encoding="utf-8").read()

OLD_CATS_LIVE = '''    cat_dist = summary.get("category_distribution", {})
    cats = {k.upper(): v for k, v in cat_dist.items()}'''

NEW_CATS_LIVE = "    cats = get_category_counts(current_user.id)"

if OLD_CATS_LIVE in api:
    api = api.replace(OLD_CATS_LIVE, NEW_CATS_LIVE)
    open(api_path, "w", encoding="utf-8").write(api)
    print("[OK] api.py  (live-feed cat_dist replaced)")


# ─────────────────────────────────────────────────────────────────
# 6. live_monitor.py /api/live-feed — sync category counts  
# ─────────────────────────────────────────────────────────────────
lm = open(lm_path, encoding="utf-8").read()
OLD_LMCAT = '''    cat_dist = summary.get("category_distribution", {})
    cats = {k.upper(): v for k, v in cat_dist.items()}'''

if OLD_LMCAT in lm:
    lm = lm.replace(OLD_LMCAT, "    cats = get_category_counts(current_user.id)")
    open(lm_path, "w", encoding="utf-8").write(lm)
    print("[OK] live_monitor.py  (live-feed cat_dist replaced)")

# ─────────────────────────────────────────────────────────────────
# 7. dashboard.py — also expose category_counts for the template
# ─────────────────────────────────────────────────────────────────
db_path = os.path.join(BASE, "routes", "dashboard.py")
db_content = open(db_path, encoding="utf-8").read()
if "get_category_counts" not in db_content:
    db_content = db_content.replace(
        "from models.database import",
        "from utils.stats import get_category_counts, CATEGORY_DISPLAY\nfrom models.database import"
    )
    # Add category_counts to render_template call
    db_content = re.sub(
        r"(return render_template\(\s*\"dashboard\.html\",)",
        r'\1\n        category_counts=get_category_counts(current_user.id),\n        category_display=CATEGORY_DISPLAY,',
        db_content
    )
    open(db_path, "w", encoding="utf-8").write(db_content)
    print("[OK] dashboard.py")
else:
    print("SKIP dashboard.py (already patched)")

print("\nAll category count routes patched to use utils.stats.get_category_counts()")
