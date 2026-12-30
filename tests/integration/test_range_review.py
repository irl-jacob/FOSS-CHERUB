"""Exercise real Git history through the offline range contract and CLI."""
from dataclasses import asdict
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import AsyncMock, patch

from app.services.range_review import changed_lines, git, markdown_report, review_range


class RangeReviewTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.repo = Path(temporary.name)
        self.git("init","-q")
        self.git("config","user.name","Fixture")
        self.git("config","user.email","fixture@example.invalid")
        (self.repo/"old.py").write_text(
            "def existing(expression):\n    return eval(expression)\n\n"
            "def helper(items):\n    return sum(items)\n" + "# unchanged context\n"*20)
        self.git("add",".")
        self.git("commit","-qm","base")
        self.base = self.git("rev-parse","HEAD")
        self.git("mv","old.py","new.py")
        with (self.repo/"new.py").open("a") as stream:
            stream.write("\ndef review(expression):\n    return eval(expression)\n")
        (self.repo/"other.js").write_text("const example = 1;\n")
        (self.repo/"unsupported.rb").write_text("puts 'hi'\n")
        (self.repo/"broken.py").write_text("def (")
        self.git("add",".")
        self.git("commit","-qm","head")
        self.head = self.git("rev-parse","HEAD")
        # The current working tree must not affect the review.
        (self.repo/"new.py").write_text("pass\n")

    def git(self,*args):
        return subprocess.check_output(["git","-C",str(self.repo),*args],text=True).strip()

    def cli(self,*args):
        root = str(Path(__file__).resolve().parents[2])
        env = dict(os.environ,PYTHONPATH=root,FOSS_CHERUB_AUTHORIZED_ROOTS=str(self.repo),
                   FOSS_CHERUB_OPENAI_API_KEY="unused",FOSS_CHERUB_CHAT_BASE_URL="http://127.0.0.1:1")
        return subprocess.run([sys.executable,"-m","app.cli.main","review","range",
                               "--base",self.base,"--head",self.head,"--no-llm",*args],
                              cwd=self.repo,env=env,capture_output=True,text=True,timeout=20)

    def test_offline_real_git_cli_and_changed_line_anchors(self):
        with patch("requests.sessions.Session.request",side_effect=AssertionError("network forbidden")):
            report = review_range(self.repo,self.base,self.head,False)
        self.assertEqual(set(report.coverage.scanned),{"new.py","other.js"})
        self.assertEqual(set(report.coverage.skipped),{"broken.py","unsupported.rb"})
        self.assertEqual(len(report.findings),1)
        finding = report.findings[0]
        self.assertEqual((finding.path,finding.rule,finding.origin),("new.py","CWE-95","scanner"))
        self.assertIn(finding.line,changed_lines(git(self.repo,"diff","-M","-U0",self.base,self.head,"--","old.py","new.py")))
        self.assertTrue(any("outside changed lines" in note for note in report.notes))
        self.assertTrue(any(c["previous_path"]=="old.py" for c in report.changes))
        result = self.cli("--output","json")
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertEqual(json.loads(result.stdout),asdict(report))
        self.assertEqual(self.cli("--output","json","--fail-on","high").returncode,2)
        markdown = self.cli("--output","markdown")
        self.assertEqual(markdown.returncode,0,markdown.stderr)
        self.assertEqual(markdown.stdout,markdown_report(report))
        self.assertIn("### Coverage",markdown.stdout)
        self.assertIn("CWE-95",markdown.stdout)
        self.assertEqual(self.cli("--output","terminal").returncode,0)
        sarif_cli = self.cli("--output","sarif")
        self.assertEqual(sarif_cli.returncode,0,sarif_cli.stderr)
        sarif_doc = json.loads(sarif_cli.stdout)
        self.assertEqual(sarif_doc["version"],"2.1.0")
        self.assertTrue(sarif_doc["runs"][0]["tool"]["driver"]["rules"])
        self.assertEqual(self.cli("--head","no-such-revision","--output","json").returncode,1)

    def test_model_missing_key_and_provider_failure(self):
        with patch.dict(os.environ,{"OPENAI_API_KEY":"","FOSS_CHERUB_OPENAI_API_KEY":""}):
            with patch("requests.sessions.Session.request",side_effect=AssertionError("network forbidden")):
                report=review_range(self.repo,self.base,self.head)
        self.assertFalse(report.coverage.inference_enabled)
        with patch("app.services.range_review.configured_model",return_value=AsyncFailure()):
            report=review_range(self.repo,self.base,self.head)
        self.assertEqual(len(report.findings),1)
        self.assertIn("new.py",report.coverage.inference_errors)
        self.assertIn("other.js",report.coverage.inference_errors)
        self.assertIn("Inference incomplete for 2 items",report.summary)

    def test_model_validation(self):
        line=review_range(self.repo,self.base,self.head,False).findings[0].line
        observation={"category":"correctness","severity":"medium","line":line,"evidence":"Example consequence"}
        model=type("Model",(),{})()
        model.complete=AsyncMock(return_value=json.dumps([observation,observation]))
        with patch("app.services.range_review.configured_model",return_value=model):
            report=review_range(self.repo,self.base,self.head)
        self.assertEqual(len(report.findings),2)
        self.assertEqual(sum(f.origin=="llm" for f in report.findings),1)
        model.complete=AsyncMock(return_value=json.dumps([dict(observation,line=999)]))
        with patch("app.services.range_review.configured_model",return_value=model):
            report=review_range(self.repo,self.base,self.head)
        self.assertEqual(len(report.findings),1)
        self.assertIn("new.py",report.coverage.inference_errors)
        self.assertIn("Inference incomplete for 2 items",report.summary)

    def test_external_provider_policy_gate_enforced_in_range_review(self):
        with patch.dict(
            os.environ,
            {
                "FOSS_CHERUB_OPENAI_API_KEY": "k",
                "FOSS_CHERUB_CHAT_BASE_URL": "http://127.0.0.1:1/v1",
                "FOSS_CHERUB_CHAT_MODEL": "m",
                "FOSS_CHERUB_ENABLE_EXTERNAL_PROVIDER": "false",
            },
            clear=False,
        ):
            report = review_range(self.repo, self.base, self.head, enable_inference=True)
        self.assertFalse(report.coverage.inference_enabled)
        self.assertIn("configuration", report.coverage.inference_errors)


    def test_malformed_configuration_retains_scanner_findings(self):
        settings = self.repo / "settings.json"
        for text in ('[]', 'null', '{"chat_base_url":123}', '{"chat_model":[]}', '{broken'):
            with self.subTest(settings=text):
                settings.write_text(text)
                with patch.dict(os.environ, {"FOSS_CHERUB_SETTINGS_PATH": str(settings),
                                            "FOSS_CHERUB_OPENAI_API_KEY": "test"}), \
                     patch("requests.sessions.Session.request", side_effect=AssertionError("network forbidden")):
                    result = review_range(self.repo, self.base, self.head)
                self.assertEqual(len(result.findings), 1)
                self.assertIn("configuration", result.coverage.inference_errors)
                self.assertIn("Inference incomplete", result.summary)


class AsyncFailure:
    async def complete(self,*args,**kwargs):
        raise TimeoutError()
