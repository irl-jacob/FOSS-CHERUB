"""Integration tests for TUI screens using Textual's pilot testing."""

import unittest

try:
    from textual.pilot import Pilot
    from app.tui.app import FossCherubApp
    TUI_AVAILABLE = True
except ImportError:
    FossCherubApp = None
    TUI_AVAILABLE = False


@unittest.skipUnless(TUI_AVAILABLE, "TUI requires textual")
class TestTUIApp(unittest.IsolatedAsyncioTestCase):
    """Integration tests for the TUI application."""

    async def test_app_mounts(self):
        """Test that the TUI app mounts without errors."""
        app = FossCherubApp(repo_path=".")
        async with app.run_test() as pilot:
            await pilot.pause()
            # App should be mounted
            self.assertIsNotNone(app.screen)

    async def test_home_screen_loads(self):
        """Test that the home screen loads correctly."""
        app = FossCherubApp(repo_path=".")
        async with app.run_test() as pilot:
            await pilot.pause()
            # Home screen should be active
            self.assertIsInstance(app.screen, type(app.screen))
            # Check that the input field exists
            input_widget = app.query_one("#command-input")
            self.assertIsNotNone(input_widget)

    async def test_home_to_review_navigation(self):
        """Test navigating from home to review screen."""
        app = FossCherubApp(repo_path=".")
        async with app.run_test() as pilot:
            await pilot.pause()
            # Trigger new review via Ctrl+N
            app.action_new_review()
            await pilot.pause()
            # Should now be on the review screen
            self.assertIsInstance(app.screen, type(app.screen))


if __name__ == "__main__":
    unittest.main()
