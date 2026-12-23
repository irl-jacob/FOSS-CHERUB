"""Unit tests for centralized path authorization and repo file containment."""

import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from crag.security import (
    authorize_repo_path,
    get_authorized_roots,
    is_authorized_root,
    resolve_repo_file,
    validate_path,
)


class TestSecurityPathAuthorization(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root1 = Path(self.temp.name) / "root1"
        self.root2 = Path(self.temp.name) / "root2"
        self.root1.mkdir()
        self.root2.mkdir()
        (self.root2 / "repo").mkdir()

    def tearDown(self):
        self.temp.cleanup()

    def test_multi_root_authorization_accepts_second_root(self):
        env = {"FOSS_CHERUB_AUTHORIZED_ROOTS": f"{self.root1},{self.root2}"}
        with patch.dict(os.environ, env, clear=False):
            self.assertEqual(get_authorized_roots(), [str(self.root1), str(self.root2)])
            target = str(self.root2 / "repo")
            self.assertTrue(is_authorized_root(target))
            ok, canon = validate_path(target)
            self.assertTrue(ok, canon)
            self.assertEqual(canon, os.path.realpath(target))
            self.assertEqual(authorize_repo_path(target, must_exist_dir=True), os.path.realpath(target))

    def test_symlinked_authorized_root_matches_realpath(self):
        link = Path(self.temp.name) / "link_to_root2"
        link.symlink_to(self.root2)
        with patch.dict(os.environ, {"FOSS_CHERUB_AUTHORIZED_ROOTS": str(link)}, clear=False):
            target = str(self.root2 / "repo")
            self.assertTrue(is_authorized_root(target))
            self.assertEqual(authorize_repo_path(target, must_exist_dir=True), os.path.realpath(target))

    def test_rejects_traversal_and_outside_repo(self):
        with patch.dict(os.environ, {"FOSS_CHERUB_AUTHORIZED_ROOTS": str(self.root1)}, clear=False):
            with self.assertRaises(ValueError):
                authorize_repo_path(str(self.root2 / "repo"))
            ok, _ = validate_path(str(self.root1 / ".." / "root2"))
            self.assertFalse(ok)

    def test_resolve_repo_file_containment_and_size_limit(self):
        inside = self.root1 / "app.py"
        inside.write_text("print(1)\n", encoding="utf-8")
        outside = self.root2 / "secret.txt"
        outside.write_text("secret", encoding="utf-8")

        self.assertEqual(resolve_repo_file(self.root1, "app.py"), inside.resolve())
        with self.assertRaises(ValueError):
            resolve_repo_file(self.root1, "../root2/secret.txt")
        with self.assertRaises(ValueError):
            resolve_repo_file(self.root1, "app.py", max_bytes=3)
