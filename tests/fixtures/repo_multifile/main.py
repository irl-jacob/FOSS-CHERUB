# tests/fixtures/repo_multifile/main.py
"""Main application entry point."""

from user_input import get_user_input
from database import save_user_data

def main():
    """Main entry point - tainted data flows from input to database."""
    user_input = get_user_input()
    save_user_data(user_input)

if __name__ == "__main__":
    main()