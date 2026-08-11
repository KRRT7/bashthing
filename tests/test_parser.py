"""Tests for debug_trap.parse_trace_line()."""

from bashthing.impl.backends.debug_trap import parse_trace_line


class TestParseTraceLineValid:
    def test_basic_cmd_event(self):
        line = "1700000000.123456\tcmd\t/home/user/test.sh\t5\tmain\tmain\techo hello"
        result = parse_trace_line(line)
        assert result is not None
        ts, event_type, source, lineno, func, cmd, stack = result
        assert ts == 1700000000123456
        assert event_type == "cmd"
        assert source == "/home/user/test.sh"
        assert lineno == 5
        assert func == "main"
        assert cmd == "echo hello"
        assert stack == ("main",)

    def test_ret_event(self):
        line = "1700000001.000000\tret\t/tmp/script.sh\t10\tgreet\t\t"
        result = parse_trace_line(line)
        assert result is not None
        ts, event_type, source, lineno, func, cmd, stack = result
        assert ts == 1700000001000000
        assert event_type == "ret"
        assert func == "greet"
        assert cmd == ""
        assert stack == ()

    def test_exit_event(self):
        line = "1700000002.500000\texit\t/tmp/script.sh\t0\tmain\tmain\t"
        result = parse_trace_line(line)
        assert result is not None
        assert result[1] == "exit"
        assert result[4] == "main"

    def test_fractional_timestamp(self):
        line = "1700000000.999999\tcmd\ttest.sh\t1\tmain\tmain\tls -la"
        result = parse_trace_line(line)
        assert result is not None
        assert result[0] == 1700000000999999

    def test_command_with_tabs(self):
        line = "1700000000.000000\tcmd\ttest.sh\t1\tmain\tmain\techo\thello\tworld"
        result = parse_trace_line(line)
        assert result is not None
        # command field captures everything after the stack column.
        assert result[5] == "echo\thello\tworld"

    def test_newline_stripped(self):
        line = "1700000000.000000\tcmd\ttest.sh\t1\tmain\tmain\techo hi\n"
        result = parse_trace_line(line)
        assert result is not None
        assert result[5] == "echo hi"


class TestParseTraceLineMalformed:
    def test_too_few_fields(self):
        line = "1700000000.000000\tcmd\ttest.sh"
        assert parse_trace_line(line) is None

    def test_four_fields(self):
        line = "1700000000.000000\tcmd\ttest.sh\t5"
        assert parse_trace_line(line) is None

    def test_bad_timestamp_letters(self):
        line = "not_a_number\tcmd\ttest.sh\t5\tmain\tmain\techo"
        assert parse_trace_line(line) is None

    def test_bad_timestamp_empty(self):
        line = "\tcmd\ttest.sh\t5\tmain\tmain\techo"
        assert parse_trace_line(line) is None

    def test_empty_string(self):
        assert parse_trace_line("") is None

    def test_only_tabs(self):
        assert parse_trace_line("\t\t\t") is None

    def test_bad_line_number_uses_zero(self):
        line = "1700000000.000000\tcmd\ttest.sh\tXYZ\tmain\tmain\techo"
        result = parse_trace_line(line)
        assert result is not None
        assert result[3] == 0


class TestParseTraceLineEdgeCases:
    def test_empty_command(self):
        line = "1700000000.000000\tcmd\ttest.sh\t1\tmain"
        result = parse_trace_line(line)
        assert result is None

    def test_very_long_command(self):
        long_cmd = "echo " + "x" * 10000
        line = f"1700000000.000000\tcmd\ttest.sh\t1\tmain\tmain\t{long_cmd}"
        result = parse_trace_line(line)
        assert result is not None
        assert result[5] == long_cmd

    def test_command_with_special_chars(self):
        line = "1700000000.000000\tcmd\ttest.sh\t1\tmain\tmain\techo $HOME && rm -rf /tmp/foo"
        result = parse_trace_line(line)
        assert result is not None
        assert result[5] == "echo $HOME && rm -rf /tmp/foo"

    def test_source_with_spaces(self):
        line = "1700000000.000000\tcmd\t/path with spaces/test.sh\t1\tmain\tmain\techo"
        result = parse_trace_line(line)
        assert result is not None
        assert result[2] == "/path with spaces/test.sh"

    def test_zero_timestamp(self):
        line = "0.000000\tcmd\ttest.sh\t1\tmain\tmain\techo"
        result = parse_trace_line(line)
        assert result is not None
        assert result[0] == 0

    def test_large_line_number(self):
        line = "1700000000.000000\tcmd\ttest.sh\t99999\tmain\tmain\techo"
        result = parse_trace_line(line)
        assert result is not None
        assert result[3] == 99999
