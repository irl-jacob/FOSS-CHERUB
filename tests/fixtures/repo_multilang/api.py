# tests/fixtures/repo_multilang/api.py
"""Python backend with SQL injection."""

import sqlite3

def get_connection():
    conn = sqlite3.connect("app.db")
    return conn

def get_user(user_id):
    """Vulnerable: SQL injection via string formatting."""
    conn = get_connection()
    cursor = conn.cursor()
    query = "SELECT * FROM users WHERE id = %s" % user_id
    cursor.execute(query)
    return cursor.fetchone()

def get_user_safe(user_id):
    """Safe: parameterized query."""
    conn = get_connection()
    cursor = conn.cursor()
    query = "SELECT * FROM users WHERE id = ?"
    cursor.execute(query, (user_id,))
    return cursor.fetchone()