import sys
import os
# Ensure root directory is in the path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app import create_app
from models.database import User

app = create_app()

print("--- TESTING USER EMAIL DECRYPTION ---")
with app.app_context():
    try:
        users = User.query.all()
        print(f"Total users: {len(users)}")
        for u in users:
            print(f"User: {u.username}")
            # Try accessing email (this triggers decryption)
            email = u.email
            print(f"  Decrypted Email: {email}")
    except Exception as e:
        print(f"Error accessing user email: {e}")
