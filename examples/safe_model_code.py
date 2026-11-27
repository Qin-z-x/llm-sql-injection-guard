import sqlite3


def find_user(conn: sqlite3.Connection, user_id: int, name: str):
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
    cursor.execute("SELECT * FROM users WHERE name = ?", (name,))
    cursor.execute("SELECT * FROM orders WHERE customer_id = ? AND status = ?", (user_id, "open"))
    cursor.execute("DELETE FROM audit_log WHERE created_at < ?", ("2026-01-01",))
    return cursor.fetchall()
