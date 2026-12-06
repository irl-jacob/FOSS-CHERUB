# tests/fixtures/repo_safe/auth.py
"""Authentication module - secure code that may look vulnerable."""

import hashlib
import hmac

def hash_password(password, salt):
    """Hash password with salt - SAFE."""
    return hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, 100000)

def verify_password(stored_hash, provided_password, salt):
    """Verify password using constant-time comparison - SAFE."""
    # SAFE: Constant-time comparison prevents timing attacks
    return hmac.compare_digest(stored_hash, hash_password(provided_password, salt))

def sanitize_username(username):
    """Sanitize username - SAFE: removes dangerous characters."""
    # SAFE: Whitelist approach - only allow alphanumeric and underscore
    sanitized = ''.join(c for c in username if c.isalnum() or c == '_')
    return sanitized

def build_query(username):
    """Build query - SAFE: uses parameterized query."""
    # SAFE: Even though string looks like SQL, it's used with parameterized execution
    query_template = "SELECT * FROM users WHERE username = %s"
    return query_template  # Template only, never executed directly