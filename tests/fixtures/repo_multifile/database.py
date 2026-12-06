# tests/fixtures/repo_multifile/database.py
"""Database module - sink for tainted data."""

import sqlite3

def save_user_data(data):
    """Save data to database - TAINT SINK."""
    conn = sqlite3.connect("app.db")
    cursor = conn.cursor()
    # VULNERABILITY: Tainted data flows directly to SQL execution
    cursor.execute("INSERT INTO users (data) VALUES ('" + data + "')")
    conn.commit()
    conn.close()

def save_user_data_safe(data):
    """Save data with parameterized query - SAFE."""
    conn = sqlite3.connect("app.db")
    cursor = conn.cursor()
    cursor.execute("INSERT INTO users (data) VALUES (?)", (data,))
    conn.commit()
    conn.close()