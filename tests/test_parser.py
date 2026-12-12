# test_parser.py - tests for log_parser.py
import os

import pytest

from log_parser import parse_log

HEADER = "timestamp,source,event_type,username,source_ip,message\n"
GOOD_ROW = "2026-03-02 09:00:00,auth_server,LOGIN_SUCCESS,sara,192.168.1.10,User logged in\n"


def write_file(tmp_path, text):
    """Create a small CSV file for one test and return its path."""
    path = tmp_path / "test_log.csv"
    path.write_text(text, encoding="utf-8")
    return str(path)


def test_valid_row_is_parsed(tmp_path):
    events, rejected = parse_log(write_file(tmp_path, HEADER + GOOD_ROW))
    assert len(events) == 1
    assert len(rejected) == 0
    event = events[0]
    assert event["event_id"] == 1
    assert event["event_type"] == "LOGIN_SUCCESS"
    assert event["username"] == "sara"
    assert event["source_ip"] == "192.168.1.10"
    assert event["line_no"] == 2


def test_event_type_is_made_upper_case(tmp_path):
    row = "2026-03-02 09:00:00,auth_server,login_failed,sara,192.168.1.10,x\n"
    events, rejected = parse_log(write_file(tmp_path, HEADER + row))
    assert events[0]["event_type"] == "LOGIN_FAILED"


def test_invalid_timestamp_is_rejected(tmp_path):
    row = "2026-13-45 09:00:00,auth_server,LOGIN_FAILED,sara,192.168.1.10,x\n"
    events, rejected = parse_log(write_file(tmp_path, HEADER + row))
    assert len(events) == 0
    assert len(rejected) == 1
    assert rejected[0]["line_no"] == 2
    assert "invalid timestamp" in rejected[0]["reason"]


def test_missing_event_type_is_rejected(tmp_path):
    row = "2026-03-02 09:00:00,auth_server,,sara,192.168.1.10,x\n"
    events, rejected = parse_log(write_file(tmp_path, HEADER + row))
    assert len(events) == 0
    assert "missing" in rejected[0]["reason"]


def test_empty_fields_row_is_rejected(tmp_path):
    events, rejected = parse_log(write_file(tmp_path, HEADER + ",,,,,\n"))
    assert len(events) == 0
    assert len(rejected) == 1


def test_garbage_line_is_rejected(tmp_path):
    events, rejected = parse_log(write_file(tmp_path, HEADER + "garbage line\n"))
    assert len(events) == 0
    assert len(rejected) == 1


def test_missing_optional_fields_are_accepted(tmp_path):
    row = "2026-03-02 09:03:00,auth_server,LOGIN_FAILED\n"     # no username, ip, message
    events, rejected = parse_log(write_file(tmp_path, HEADER + row))
    assert len(events) == 1
    assert events[0]["username"] is None
    assert events[0]["source_ip"] is None


def test_bad_rows_do_not_stop_good_rows(tmp_path):
    text = HEADER + "bad line\n" + GOOD_ROW
    events, rejected = parse_log(write_file(tmp_path, text))
    assert len(events) == 1
    assert len(rejected) == 1
    assert events[0]["line_no"] == 3        # the good row is on line 3


def test_missing_file_raises_error():
    with pytest.raises(FileNotFoundError):
        parse_log("data/this_file_does_not_exist.csv")


def test_non_csv_file_is_refused(tmp_path):
    path = tmp_path / "notes.txt"
    path.write_text("hello", encoding="utf-8")
    with pytest.raises(ValueError):
        parse_log(str(path))


def test_malformed_sample_file():
    """Uses the file made in Week 2: 4 good rows and 4 bad rows."""
    root = os.path.join(os.path.dirname(__file__), "..")
    events, rejected = parse_log(os.path.join(root, "data", "malformed_sample.csv"))
    assert len(events) == 4
    assert len(rejected) == 4