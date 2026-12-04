import pytest

from soc_copilot.exceptions import UnsupportedFormatError
from soc_copilot.ingestion.detection import detect_format
from soc_copilot.ingestion.fileio import detect_encoding


@pytest.mark.parametrize(
    "file_name, expected",
    [
        ("windows_security.json", "json"),
        ("windows_security.txt", "windows_text"),
        ("linux_auth.log", "linux_syslog"),
        ("linux_journal.jsonl", "json"),
    ],
)
def test_detects_sample_formats(samples_dir, file_name, expected):
    assert detect_format(samples_dir / file_name) == expected


def test_detection_ignores_extension(write_file):
    path = write_file("misnamed.json", "Nov 28 08:15:02 web01 sshd[1]: hello\n")
    assert detect_format(path) == "linux_syslog"


def test_empty_file_is_rejected(write_file):
    with pytest.raises(UnsupportedFormatError, match="empty"):
        detect_format(write_file("empty.log", "\n\n  \n"))


def test_unknown_content_is_rejected(write_file):
    with pytest.raises(UnsupportedFormatError, match="could not detect"):
        detect_format(write_file("random.txt", "hello\nworld\n"))


@pytest.mark.parametrize(
    "encoding, expected",
    [("utf-8", "utf-8"), ("utf-8-sig", "utf-8-sig"), ("utf-16", "utf-16")],
)
def test_detect_encoding(write_file, encoding, expected):
    path = write_file(f"enc-{encoding}.log", "Nov 28 08:15:02 web01 sshd[1]: hi\n", encoding)
    assert detect_encoding(path) == expected
    assert detect_format(path) == "linux_syslog"
