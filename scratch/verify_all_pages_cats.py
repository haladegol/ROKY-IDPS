from app import create_app

app = create_app()
with app.app_context():
    from flask import url_for
    from models.database import User
    user = User.query.filter_by(username="ADMIN").first()
    if not user:
        user = User.query.first()
        
    print(f"Testing environment with user: {user.username} (ID: {user.id})")
    
    # 1. Test utils.stats central counts
    from utils.stats import get_category_counts, get_session_severity_counts
    cats = get_category_counts(user.id)
    sevs = get_session_severity_counts(user.id)
    print("  utils.stats.get_category_counts:", cats)
    print("  utils.stats.get_session_severity_counts:", sevs)
    
    # 2. Test importing and compiling admin route methods
    from routes.admin import _get_category_stats, _get_analysis_stats
    # Mock request context and current_user to test admin helpers
    from flask_login import login_user
    with app.test_request_context():
        login_user(user)
        admin_cats = _get_category_stats()
        print("  admin._get_category_stats:", admin_cats)
        
        # Verify identical values
        assert admin_cats == cats, "Admin category stats do not match canonical stats!"
        print("  [OK] Admin stats perfectly synced!")
        
    # 3. Test importing live_monitor route index rendering
    from routes.live_monitor import index as live_monitor_index
    with app.test_request_context():
        login_user(user)
        # Simply execute index to make sure it runs without exceptions
        try:
            res = live_monitor_index()
            print("  [OK] Live monitor index route runs perfectly!")
        except Exception as e:
            print("  [ERROR] Live monitor index route failed:", e)
            raise e
            
    # 4. Test dashboard index rendering
    from routes.dashboard import index as dashboard_index
    with app.test_request_context():
        login_user(user)
        try:
            res = dashboard_index()
            print("  [OK] Dashboard index route runs perfectly!")
        except Exception as e:
            print("  [ERROR] Dashboard index route failed:", e)
            raise e

    # 5. Test model insights route
    from routes.model_insights import stage2 as insights_stage2
    with app.test_request_context():
        login_user(user)
        try:
            res = insights_stage2()
            print("  [OK] Model insights stage2 route runs perfectly!")
        except Exception as e:
            print("  [ERROR] Model insights stage2 route failed:", e)
            raise e

    print("\nALL DASHBOARD AND PAGE CATEGORY COUNT INTEGRATION TESTS PASSED SUCCESSFULLY! 🚀")
