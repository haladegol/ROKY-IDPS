import sys
import os
# Ensure root directory is in the path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app import create_app
from routes.chatbot import _get_roky_system_telemetry
from utils.stats import get_session_severity_counts

app = create_app()

print("--- VERIFYING ROKY-IDPS INTEGRATED PIPELINE STATS ---")
with app.app_context():
    try:
        # Fetch global context variables to see if our inject_severity_counts processor is registering correct dataset numbers
        processors = app.template_context_processors
        injected = {}
        for p in processors:
            try:
                res = p()
                if "dataset_total_flows" in res:
                    injected.update(res)
            except Exception:
                pass
                
        print("Success! Injected global context values:")
        for k, v in injected.items():
            print(f"[{k}]: {v}")
            
        print("\nVerifying session specific counts for first user:")
        # Test specific session query
        counts_default = get_session_severity_counts(1)
        print(f"Default severity counts: {counts_default}")
        
    except Exception as e:
        print(f"Error: {e}")
