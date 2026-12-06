# tests/fixtures/repo_semantic/processor.py
"""Data processor - semantic relationships without keyword overlap."""

class DataProcessor:
    def process(self, data):
        """Process data through pipeline."""
        validated = self._validate(data)
        transformed = self._transform(validated)
        return self._store(transformed)

    def _validate(self, data):
        """Validate data before processing."""
        if data is None:
            raise ValueError("Data cannot be None")
        return data

    def _transform(self, data):
        """Transform data to canonical format."""
        return data.strip().lower()

    def _store(self, data):
        """Store data to persistent storage."""
        # Storage implementation
        pass

class DataValidator:
    """Standalone validator - semantically related to _validate but no shared keywords."""

    def check(self, value):
        """Check if value is valid - semantically related to DataProcessor._validate."""
        return value is not None and len(str(value)) > 0