# tests/fixtures/repo_structural/auth.py
"""Authentication module - structural relationships needed."""

class Authenticator:
    def authenticate(self, username, password):
        """Authenticate user - calls validate_credentials."""
        if not self.validate_credentials(username, password):
            return False
        return self.create_session(username)

    def validate_credentials(self, username, password):
        """Validate credentials - the actual security check."""
        if not username or not password:
            return False
        return True

    def create_session(self, username):
        """Create user session - called after successful auth."""
        return {"user": username, "authenticated": True}

class AuditLogger:
    def log_auth_attempt(self, username, success):
        """Log authentication attempt - called by audit middleware."""
        pass

def audit_middleware(authenticator, logger):
    """Middleware that calls both authenticator and logger."""
    result = authenticator.authenticate("user", "pass")
    logger.log_auth_attempt("user", result is not False)
    return result