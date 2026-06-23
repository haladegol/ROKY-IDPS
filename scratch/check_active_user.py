from app import create_app
from models.database import db, User, AnalysisSession, AttackLog

app = create_app()
with app.app_context():
    print("--- Users ---")
    for u in User.query.all():
        completed_sessions = AnalysisSession.query.filter_by(user_id=u.id, status="completed").count()
        logs_count = AttackLog.query.filter_by(user_id=u.id).count()
        print(f"User: {u.username} (ID: {u.id}), Completed Sessions: {completed_sessions}, Attack Logs: {logs_count}")
        
        latest_session = AnalysisSession.query.filter_by(user_id=u.id, status="completed").order_by(AnalysisSession.upload_time.desc()).first()
        if latest_session:
            logs_with_filename = AttackLog.query.filter_by(user_id=u.id, filename=latest_session.filename).count()
            print(f"  Latest Completed Session: {latest_session.filename}")
            print(f"  Logs with latest filename: {logs_with_filename}")
