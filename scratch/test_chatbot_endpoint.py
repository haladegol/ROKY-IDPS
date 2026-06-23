import sys
import os
# Ensure root directory is in the path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app import create_app
from routes.chatbot import _get_roky_system_telemetry, _build_ai_prompt

app = create_app()

print("--- TESTING ROKY CHATBOT TELEMETRY SYSTEM ---")
with app.app_context():
    try:
        telemetry = _get_roky_system_telemetry()
        print("Success fetching telemetry:")
        for k, v in telemetry.items():
            print(f"[{k}]:")
            print(f"  {v}")
            print()
            
        print("--- TESTING AI PROMPT ASSEMBLY ---")
        chat_history = [
            {"role": "user", "content": "What is our alert count?"},
            {"role": "model", "content": "The system reports 141,738 alerts detected from our latest telemetry baseline."}
        ]
        prompt = _build_ai_prompt("Why is the anomaly rate so high?", telemetry, chat_history)
        print("Assembled prompt:")
        print(prompt)
        
    except Exception as e:
        print(f"Error: {e}")
