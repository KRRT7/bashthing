"""Tests for ShellCheck backend parsing and filtering."""

import json
from unittest.mock import patch

from bashthing.impl.backends.shellcheck import PERF_CODES, is_available, run


class TestShellcheckParsing:
    def mock_run(self, comments):
        """Create a mock subprocess result with the given ShellCheck comments."""
        output = json.dumps({"comments": comments})

        class FakeResult:
            returncode = 0
            stdout = output
            stderr = ""

        return FakeResult()

    def test_parses_perf_relevant_finding(self):
        comments = [
            {
                "file": "/tmp/test.sh",
                "line": 10,
                "column": 5,
                "level": "style",
                "code": 2002,
                "message": "Useless cat. Consider 'cmd < file | ..' or 'cmd file | ..' instead.",
            }
        ]
        with patch("subprocess.run", return_value=self.mock_run(comments)):
            findings = run("/tmp/test.sh")
        assert len(findings) == 1
        source, line, col, level, code, message = findings[0]
        assert source == "/tmp/test.sh"
        assert line == 10
        assert col == 5
        assert level == "style"
        assert code == "SC2002"
        assert "Useless cat" in message

    def test_filters_non_perf_codes(self):
        comments = [
            {
                "file": "/tmp/test.sh",
                "line": 1,
                "column": 1,
                "level": "warning",
                "code": 2034,
                "message": "Variable appears unused.",
            }
        ]
        with patch("subprocess.run", return_value=self.mock_run(comments)):
            findings = run("/tmp/test.sh")
        assert len(findings) == 0

    def test_multiple_findings_mixed(self):
        comments = [
            {"file": "t.sh", "line": 1, "column": 1, "level": "style", "code": 2001, "message": "msg1"},
            {"file": "t.sh", "line": 2, "column": 1, "level": "warning", "code": 9999, "message": "irrelevant"},
            {"file": "t.sh", "line": 3, "column": 1, "level": "style", "code": 2005, "message": "msg2"},
            {"file": "t.sh", "line": 4, "column": 1, "level": "info", "code": 2086, "message": "msg3"},
        ]
        with patch("subprocess.run", return_value=self.mock_run(comments)):
            findings = run("t.sh")
        # SC2001, SC2005, SC2086 are perf-relevant; SC9999 is not
        assert len(findings) == 3
        codes = {f[4] for f in findings}
        assert codes == {"SC2001", "SC2005", "SC2086"}

    def test_empty_output(self):
        class FakeResult:
            returncode = 0
            stdout = ""
            stderr = ""

        with patch("subprocess.run", return_value=FakeResult()):
            findings = run("/tmp/test.sh")
        assert findings == []

    def test_invalid_json_output(self):
        class FakeResult:
            returncode = 0
            stdout = "not json at all"
            stderr = ""

        with patch("subprocess.run", return_value=FakeResult()):
            findings = run("/tmp/test.sh")
        assert findings == []

    def test_no_comments_key(self):
        class FakeResult:
            returncode = 0
            stdout = json.dumps({"other_key": []})
            stderr = ""

        with patch("subprocess.run", return_value=FakeResult()):
            findings = run("/tmp/test.sh")
        assert findings == []


class TestIsAvailable:
    def test_returns_true_when_shellcheck_found(self):
        with patch("bashthing.impl.backends.shellcheck.which", return_value="/usr/bin/shellcheck"):
            assert is_available() is True

    def test_returns_false_when_shellcheck_not_found(self):
        with patch("bashthing.impl.backends.shellcheck.which", return_value=None):
            assert is_available() is False


class TestPerfCodes:
    def test_expected_codes_present(self):
        assert "SC2002" in PERF_CODES
        assert "SC2086" in PERF_CODES
        assert "SC2129" in PERF_CODES
        assert "SC2155" in PERF_CODES

    def test_non_perf_codes_absent(self):
        assert "SC2034" not in PERF_CODES
        assert "SC1000" not in PERF_CODES
