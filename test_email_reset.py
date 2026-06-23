"""
ROKY-IDPS Password Reset Email Integration Test
--------------------------------------------------
Tests the full end-to-end flow:
  1. Start local SMTP debug server on port 1025
  2. POST /forgot-password -> triggers email
  3. Parse reset link from SMTP stdout
  4. GET  /reset-password/confirm/<token> -> confirm page loads
  5. POST /reset-password/confirm/<token> -> save new password
  6. Verify login with new password
  7. Restore original password
"""
import sys
import os
import subprocess
import time
import re

# Force UTF-8 for this script itself
if hasattr(sys.stdout, 'buffer'):
    import io
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace', line_buffering=True)

from app import create_app
from models.database import db, User


def wait_for_smtp_ready(proc, timeout=15):
    """Block until SMTP server prints the LISTENING sentinel or crashes."""
    deadline = time.time() + timeout
    buf = []
    while time.time() < deadline:
        # readline() with timeout via select is complex on Windows;
        # instead we poll with a short sleep to avoid permanent block
        line = proc.stdout.readline()
        if line:
            buf.append(line)
            print(f"  [smtp] {line.rstrip()}")
            if "ROKY LOCAL SMTP SERVER LISTENING" in line:
                return True, buf
        if proc.poll() is not None:
            # Process died
            remaining_err = proc.stderr.read() if proc.stderr else ""
            print(f"[-] SMTP server died unexpectedly!\n{''.join(buf)}\nSTDERR:\n{remaining_err}")
            return False, buf
    return False, buf


def test_email_based_reset():
    print("\n" + "=" * 60)
    print("ROKY-IDPS PASSWORD RESET EMAIL — INTEGRATION TEST")
    print("=" * 60)

    # Build env with PYTHONIOENCODING=utf-8 so subprocess has UTF-8 stdout
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"

    # 1. Start the SMTP server subprocess
    print("\n[1] Starting ROKY local SMTP server on port 1025...")
    smtp_proc = subprocess.Popen(
        [sys.executable, 'scripts/local_email_server.py'],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding='utf-8',
        errors='replace',
        env=env,
    )

    # 2. Wait until server is ready (blocking on sentinel line)
    ready, startup_buf = wait_for_smtp_ready(smtp_proc, timeout=15)
    if not ready:
        smtp_proc.kill()
        print("[-] FAILED: SMTP server did not start in time.")
        sys.exit(1)
    print("[+] SMTP server is listening!\n")

    # Small delay to ensure socket is fully accepting
    time.sleep(0.3)

    app = create_app()
    app.config['TESTING'] = True
    app.config['WTF_CSRF_ENABLED'] = False

    try:
        with app.test_client() as client:
            with app.app_context():
                # Find the admin user
                user = User.query.filter_by(username='admin').first()
                if not user:
                    print("[-] No admin user found. Please seed the database first.")
                    sys.exit(1)

                original_hash = user.password_hash
                email = user.email.strip()
                print(f"[2] Testing with user: {user.username} | email: {email}")

                # 3. POST forgot-password to trigger email dispatch
                print("[3] POSTing to /forgot-password ...")
                resp = client.post('/forgot-password', data={
                    'username': user.username,
                    'email': email
                }, follow_redirects=True)
                print(f"    Response status: {resp.status_code}")
                assert resp.status_code == 200, f"Expected 200, got {resp.status_code}"

                # 4. Wait for SMTP to receive and log the email
                print("[4] Waiting for SMTP to capture the email (2 sec)...")
                time.sleep(2.0)

                # 5. Terminate SMTP and collect all output
                smtp_proc.terminate()
                try:
                    smtp_out, smtp_err = smtp_proc.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    smtp_proc.kill()
                    smtp_out, smtp_err = smtp_proc.communicate()

                full_output = "".join(startup_buf) + smtp_out
                if smtp_err:
                    print(f"[smtp stderr]\n{smtp_err}")

                print("\n[SMTP CAPTURED OUTPUT]")
                print("=" * 60)
                print(full_output)
                print("=" * 60 + "\n")

                # 6. Extract reset link
                link_match = re.search(
                    r'http[s]?://[^\s\r\n]+/reset-password/confirm/[^\s\r\n]+',
                    full_output
                )
                assert link_match is not None, (
                    "FAILED: No reset link found in SMTP output.\n"
                    "Check that the Flask app is connecting to 127.0.0.1:1025.\n"
                    f"Full output:\n{full_output}"
                )
                reset_link = link_match.group(0).rstrip('.')
                token = reset_link.split('/')[-1]
                print(f"[5] Captured reset link: {reset_link}")
                print(f"    Token (first 20): {token[:20]}...\n")

                # 7. GET confirm page
                print("[6] GETting confirm page...")
                page_resp = client.get(f'/reset-password/confirm/{token}')
                assert page_resp.status_code == 200, f"Expected 200, got {page_resp.status_code}"
                print("    Confirm page loaded OK")

                # 8. POST new password
                print("[7] POSTing new password...")
                save_resp = client.post(f'/reset-password/confirm/{token}', data={
                    'password': 'newsecurepassword123',
                    'confirm_password': 'newsecurepassword123'
                }, follow_redirects=True)
                assert save_resp.status_code == 200
                print("    Password saved OK")

                # 9. Verify the hash changed
                db.session.refresh(user)
                assert user.password_hash != original_hash, "Password hash did not change!"
                print("    DB hash updated — verified")

                # 10. Test login with new password
                print("[8] Testing login with new password...")
                login_resp = client.post('/login', data={
                    'username': user.username,
                    'password': 'newsecurepassword123'
                }, follow_redirects=True)
                assert login_resp.status_code == 200
                print("    Login successful with new password")

                # 11. Restore original password
                user.set_password('admin123')
                db.session.commit()
                print("    Original password restored")

    finally:
        if smtp_proc.poll() is None:
            smtp_proc.kill()

    print("\n" + "=" * 60)
    print("[PASS] ALL EMAIL RESET SCENARIOS PASSED SUCCESSFULLY!")
    print("=" * 60 + "\n")


if __name__ == '__main__':
    test_email_based_reset()
