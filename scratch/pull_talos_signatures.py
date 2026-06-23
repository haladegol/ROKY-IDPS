import sys
import os

# Add workspace root to system path
sys.path.insert(0, r"c:\Users\asus\Downloads\roky2")

from app import create_app
from utils.threat_intel import sync_talos

def run_sync():
    app = create_app()
    with app.app_context():
        print("Starting Cisco Talos / Snort Community rules sync. This will fetch official community signatures...")
        success, message = sync_talos()
        print(f"Status: {success}")
        print(f"Message: {message}")

if __name__ == "__main__":
    run_sync()
