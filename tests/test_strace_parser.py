"""Tests for syscalls.parse_strace_line()."""

from bashthing.impl.backends.syscalls import parse_strace_line


class TestParseStraceLineBasic:
    def test_epoch_timestamp_without_duration(self):
        result = parse_strace_line("1700000000.123456 getpid() = 42")
        assert result is not None
        assert result.timestamp_us == 1700000000123456
        assert result.duration_us == 0

    def test_simple_read_syscall(self):
        line = '12:30:45.123456 read(3, "data", 1024) = 4 <0.000012>'
        result = parse_strace_line(line)
        assert result is not None
        ts, pid, syscall, args, duration_us, ret = result
        assert ts == (12 * 3600 + 30 * 60 + 45) * 1_000_000 + 123456
        assert pid == 0
        assert syscall == "read"
        assert args == '3, "data", 1024'
        assert duration_us == 12
        assert ret == "4"

    def test_write_syscall(self):
        line = '09:15:00.000001 write(1, "hello\\n", 6) = 6 <0.000005>'
        result = parse_strace_line(line)
        assert result is not None
        assert result[2] == "write"
        assert result[5] == "6"

    def test_open_syscall_negative_result(self):
        line = '10:00:00.500000 open("/etc/foo", O_RDONLY) = -1 <0.000100>'
        result = parse_strace_line(line)
        assert result is not None
        assert result[2] == "open"
        assert result[5] == "-1"
        assert result[4] == 100

    def test_no_duration_field(self):
        line = "10:00:00.500000 close(3) = 0"
        result = parse_strace_line(line)
        assert result is not None
        assert result[2] == "close"
        assert result[4] == 0  # duration is 0 when missing

    def test_clock_boundary(self):
        line = "23:59:59.999999 getpid() = 1234 <0.000001>"
        result = parse_strace_line(line)
        assert result is not None
        expected_ts = (23 * 3600 + 59 * 60 + 59) * 1_000_000 + 999999
        assert result[0] == expected_ts

    def test_midnight(self):
        line = "00:00:00.000000 brk(0) = 0x5600000 <0.000002>"
        result = parse_strace_line(line)
        assert result is not None
        assert result[0] == 0


class TestParseStraceLinePidPrefix:
    def test_pid_prefix(self):
        line = '[pid 12345] 12:30:45.123456 read(3, "buf", 512) = 512 <0.000010>'
        result = parse_strace_line(line)
        assert result is not None
        ts, pid, syscall, args, duration_us, ret = result
        assert pid == 12345
        assert syscall == "read"
        assert duration_us == 10

    def test_pid_prefix_with_spaces(self):
        line = '[pid  9876] 01:02:03.456789 write(2, "err", 3) = 3 <0.000001>'
        result = parse_strace_line(line)
        assert result is not None
        assert result[1] == 9876
        assert result[2] == "write"

    def test_pid_large_number(self):
        line = "[pid 999999] 05:00:00.000000 mmap(NULL, 4096, 3, 34, -1, 0) = 0x7f1234 <0.000020>"
        result = parse_strace_line(line)
        assert result is not None
        assert result[1] == 999999
        assert result[2] == "mmap"


class TestParseStraceLineMalformed:
    def test_empty_string(self):
        assert parse_strace_line("") is None

    def test_garbage(self):
        assert parse_strace_line("this is not strace output") is None

    def test_incomplete_line(self):
        assert parse_strace_line("12:30:45.123456 read(") is None

    def test_signal_line(self):
        assert parse_strace_line("--- SIGCHLD {si_signo=SIGCHLD} ---") is None

    def test_unfinished_line(self):
        assert parse_strace_line("12:30:45.123456 read(3,  <unfinished ...>") is None

    def test_resumed_line(self):
        assert parse_strace_line('<... read resumed> "data", 1024) = 4 <0.000001>') is None
