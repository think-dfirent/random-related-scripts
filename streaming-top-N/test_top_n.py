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


@pytest.mark.parametrize(
    ("records", "expected_msg"),
    [
        ([], "empty file"),
        ([["srcip", "", "dstip"]], "empty header"),
        ([[], ["10.10.10.20", "10.10.30.20", "8080"]], "blank"),
        ([["src_ip", "src_ip"]], "duplicate"),
        ([["src_ip", "src_ip "]], "duplicate"),
        ([["src_ip", " src_ip "]], "duplicate"),
    ],
)
def test_read_header_invalid(records, expected_msg):
    with pytest.raises(ValueError, match=f"(?i){expected_msg}"):
        read_header(iter(records))


def test_read_header_strip_column_names():
    records = iter(
        [
            [
                "srcip ",
                " srcport",
            ]
        ]
    )
    assert read_header(records) == ["srcip", "srcport"]
