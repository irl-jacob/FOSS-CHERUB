# tests/fixtures/repo_noevidence/config.py
"""Configuration module - no security vulnerabilities."""

import os

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///app.db")
DEBUG = os.getenv("DEBUG", "False") == "True"
SECRET_KEY = os.getenv("SECRET_KEY", "default-secret")

def get_config(key):
    """Get configuration value."""
    return globals().get(key, None)

def set_config(key, value):
    """Set configuration value."""
    globals()[key] = value