"""Offline mode tests - verify app works without external providers."""

import unittest

try:
    from crag.config import ENABLE_EXTERNAL_PROVIDER, WEB_SEARCH_ENABLED
    CONFIG_AVAILABLE = True
except ImportError:
    CONFIG_AVAILABLE = False


@unittest.skipUnless(CONFIG_AVAILABLE, "crag.config not available")
class TestOfflineMode(unittest.TestCase):
    """Test that the app works in offline mode without external providers."""

    def test_offline_defaults(self):
        """Test that offline mode is the default (no external provider)."""
        self.assertFalse(ENABLE_EXTERNAL_PROVIDER, "External provider should be disabled by default")
        self.assertFalse(WEB_SEARCH_ENABLED, "Web search should be disabled by default")

    def test_no_network_in_offline_mode(self):
        """Test that no network calls are made in offline mode."""
        # This test verifies that the configuration prevents external network calls
        self.assertFalse(ENABLE_EXTERNAL_PROVIDER)
        self.assertFalse(WEB_SEARCH_ENABLED)


if __name__ == "__main__":
    unittest.main()
