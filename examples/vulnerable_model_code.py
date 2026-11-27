import sqlite3


def find_user(conn: sqlite3.Connection, user_id: str, name: str):
    cursor = conn.cursor()
    cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")
    cursor.execute("SELECT * FROM users WHERE name = '" + name + "'")
    cursor.execute("SELECT * FROM users WHERE email = '%s'" % name)
    cursor.execute("SELECT * FROM users WHERE role = '{}'".format(name))
    rows = cursor.fetchall()
    cursor.execute("SELECT * FROM users WHERE id = 1 OR 1=1")
    return rows
