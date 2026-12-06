# tests/fixtures/repo_misleading/validator.py
"""Input validator - unrelated validation code."""

import re

def validate_email(email):
    """Validate email format - unrelated to SQL injection."""
    pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
    return re.match(pattern, email) is not None

def validate_username(username):
    """Validate username - similar naming to SQL functions but unrelated."""
    if len(username) < 3:
        return False
    if len(username) > 50:
        return False
    return True

def sanitize_input(text):
    """Sanitize generic input - similar name to security function but different purpose."""
    return text.strip()