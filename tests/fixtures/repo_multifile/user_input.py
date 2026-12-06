# tests/fixtures/repo_multifile/user_input.py
"""User input module - source of tainted data."""

import sys

def get_user_input():
    """Get input from command line - TAINT SOURCE."""
    return sys.argv[1]

def get_user_input_safe():
    """Get input with validation - SAFE."""
    value = sys.argv[1]
    if not value or len(value) > 100:
        raise ValueError("Invalid input")
    return value