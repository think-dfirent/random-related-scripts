import pytest
from top_n import read_header


@pytest.fixture
def records():
    return iter(
        [
            [
                "date",
                "time",
                "srcip",
                "srcport",
                "dstip",
                "dstport",
                "proto",
                "app",
                "action",
            ],
            [
                "2026-01-10",
                "10:00",
                "101.22.32.198",
                "48201",
                "10.10.20.30",
                "443",
                "https",
                "https",
                "deny",
            ],
        ]
    )


def test_read_header_return_ok(records):
    header = read_header(records)
    assert header == [
        "date",
        "time",
        "srcip",
        "srcport",
        "dstip",
        "dstport",
        "proto",
        "app",
        "action",
    ]
    first_row = next(records)
    assert first_row == [
        "2026-01-10",
        "10:00",
        "101.22.32.198",
        "48201",
        "10.10.20.30",
        "443",
        "https",
        "https",
        "deny",
    ]


def test_read_header_empty_file():
    records = iter([])
    with pytest.raises(ValueError):
        read_header(records)


def test_read_header_blank_header():
    records = iter([[], ["10.10.10.20", "10.10.30.20", "8080"]])
    with pytest.raises(ValueError, match="empty"):
        read_header(records)


def test_read_header_duplicate_column():
    records = iter([["srcip", "dstip", "dstip"]])
    with pytest.raises(ValueError, match="duplicate"):
        read_header(records)
