import sqlite3; print(sqlite3.connect('instance/roky.db').execute('SELECT sql FROM sqlite_master WHERE type=''table'' AND name=''users''').fetchone()[0])
