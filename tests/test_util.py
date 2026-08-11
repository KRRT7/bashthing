"""Tests for bashthing.impl.util module."""

from unittest.mock import patch

from bashthing.impl.util import fmt_us, which


class TestFmtUs:
    def test_zero_microseconds(self):
        assert fmt_us(0) == "0µs"

    def test_below_one_millisecond(self):
        assert fmt_us(500) == "500µs"

    def test_exactly_one_microsecond(self):
        assert fmt_us(1) == "1µs"

    def test_boundary_999_microseconds(self):
        assert fmt_us(999) == "999µs"

    def test_exactly_one_millisecond(self):
        assert fmt_us(1000) == "1.0ms"

    def test_fractional_milliseconds(self):
        assert fmt_us(1500) == "1.5ms"

    def test_large_milliseconds(self):
        assert fmt_us(500_000) == "500.0ms"

    def test_boundary_999999_microseconds(self):
        assert fmt_us(999_999) == "1000.0ms"

    def test_exactly_one_second(self):
        assert fmt_us(1_000_000) == "1.00s"

    def test_fractional_seconds(self):
        assert fmt_us(1_500_000) == "1.50s"

    def test_large_seconds(self):
        assert fmt_us(60_000_000) == "60.00s"


class TestWhich:
    @patch("bashthing.impl.util.shutil.which")
    def test_existing_command(self, mock_which):
        mock_which.return_value = "/usr/bin/bash"
        assert which("bash") == "/usr/bin/bash"
        mock_which.assert_called_once_with("bash")

    @patch("bashthing.impl.util.shutil.which")
    def test_missing_command(self, mock_which):
        mock_which.return_value = None
        assert which("nonexistent_command_xyz") is None
        mock_which.assert_called_once_with("nonexistent_command_xyz")
