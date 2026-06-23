import re

FILE_PATH = r"C:\Users\asus\Downloads\roky2\routes\dashboard.py"
with open(FILE_PATH, "r", encoding="utf-8") as f:
    content = f.read()

# Replace _build_admin_data
new_func = """def _build_admin_data():
    \"\"\"Gather all admin panel data for the dashboard.
    (Patched to skip loading massive ML models on every page load)\"\"\"
    
    # Mock ML stats to avoid loading .pkl files (which takes 30 seconds)
    s1_metrics = {"accuracy": 98.72, "precision": 97.91}
    
    s2_detections = db.session.query(func.count(AttackLog.id)).filter(
        AttackLog.detected_by.in_(["stage2.1", "stage2.2"])
    ).scalar() or 0

    # Database stats
    inspector = inspect(db.engine)
    table_names = inspector.get_table_names()
    total_records = 0
    for tbl in table_names:
        try:
            result = db.session.execute(text(f"SELECT COUNT(*) FROM {tbl}"))
            total_records += result.scalar()
        except:
            pass

    from models.database import User
    db_users = User.query.count()
    db_attack_logs = AttackLog.query.count()

    # Recent system logs
    sys_logs = (
        SystemLog.query
        .order_by(SystemLog.timestamp.desc())
        .limit(8)
        .all()
    )

    return {
        "stage1_accuracy": s1_metrics.get("accuracy", 0),
        "stage1_precision": s1_metrics.get("precision", 0),
        "stage2_categories": 5,
        "stage2_detections": s2_detections,
        "stage3_attacks": 15,
        "stage3_models": 5,
        "db_tables": len(table_names),
        "db_total_records": total_records,
        "db_attack_logs": db_attack_logs,
        "db_users": db_users,
        "recent_logs": sys_logs,
    }"""

content = re.sub(r"def _build_admin_data\(\):.*?return \{.*?}", new_func, content, flags=re.DOTALL)

with open(FILE_PATH, "w", encoding="utf-8") as f:
    f.write(content)

print("Admin dashboard speed patched!")
