# tests/fixtures/repo_sqli/app.py
"""Vulnerable Flask application with SQL injection."""

from flask import Flask, request
import sqlite3

app = Flask(__name__)


def get_db_connection():
    conn = sqlite3.connect("database.db")
    return conn


@app.route("/login")
def login():
    """Vulnerable login endpoint - SQL injection via string concatenation."""
    username = request.args.get("username", "")
    password = request.args.get("password", "")

    conn = get_db_connection()
    cursor = conn.cursor()

    # VULNERABILITY: String concatenation in SQL query
    query = "SELECT * FROM users WHERE username = '" + username + "' AND password = '" + password + "'"
    cursor.execute(query)

    result = cursor.fetchone()
    conn.close()
    return str(result)


@app.route("/profile")
def profile():
    """Vulnerable profile endpoint - SQL injection via f-string."""
    user_id = request.args.get("id", "")

    conn = get_db_connection()
    cursor = conn.cursor()

    # VULNERABILITY: f-string interpolation in SQL query
    query = f"SELECT * FROM users WHERE id = {user_id}"
    cursor.execute(query)

    result = cursor.fetchone()
    conn.close()
    return str(result)


def safe_login(username, password):
    """Safe login using parameterized queries."""
    conn = get_db_connection()
    cursor = conn.cursor()

    # SAFE: Parameterized query prevents SQL injection
    query = "SELECT * FROM users WHERE username = ? AND password = ?"
    cursor.execute(query, (username, password))

    result = cursor.fetchone()
    conn.close()
    return result
