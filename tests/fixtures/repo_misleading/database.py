# tests/fixtures/repo_misleading/database.py
"""Database module - actual SQL injection vulnerability."""

import sqlite3

def get_user(user_id):
    """Vulnerable: SQL injection via string concatenation."""
    conn = sqlite3.connect("app.db")
    cursor = conn.cursor()
    query = "SELECT * FROM users WHERE id = " + user_id
    cursor.execute(query)
    return cursor.fetchone()

def get_user_safe(user_id):
    """Safe: parameterized query."""
    conn = sqlite3.connect("app.db")
    cursor = conn.cursor()
    query = "SELECT * FROM users WHERE id = ?"
    cursor.execute(query, (user_id,))
    return cursor.fetchone()