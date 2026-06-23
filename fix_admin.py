"""Force-set is_admin=True for the ADMIN user in roky_secure.db."""
import sqlite3

conn = sqlite3.connect('roky_secure.db')
cur = conn.cursor()

# Make all these usernames admins
admin_usernames = ['ADMIN', 'adminadmin_neo', 'hagar', 'hala']

for username in admin_usernames:
    cur.execute('UPDATE users SET is_admin=1 WHERE username=?', (username,))
    print(f'Updated {username}: {cur.rowcount} row(s) affected')

conn.commit()

# Verify
cur.execute('SELECT id, username, is_admin FROM users')
for row in cur.fetchall():
    print(row)

conn.close()
print('\nDone. Restart Flask server for changes to take effect.')
