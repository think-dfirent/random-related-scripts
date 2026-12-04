import pytest
from top_n import Stats, iter_rows, read_header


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
            [
                "2026-01-10",
                "10:01",
                "101.22.32.198",
                "48201",
                "10.10.20.30",
                "443",
                "https",
                "https",
                "allow",
            ],
            [],
        ]
    )


@pytest.fixture
def header():
    return ["date", "srcip"]


@pytest.fixture
def body():
    return iter(
        [
            [
                "2026-01-10",
                "101.22.32.198",
            ],
            [
                "2026-01-10",
                "10:00",
                "101.22.32.198",
                "48201",
                "10.10.20.30",
            ],
            [
                "2026-01-10",
            ],
            [],
            [
                "2026-01-11",
                "101.22.32.198",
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
    ("raw_records", "expected_msg"),
    [
        ([], "empty file"),
        ([["srcip", "    ", "dstip"]], "empty column"),
        ([[], ["10.10.10.20", "10.10.30.20", "8080"]], "blank"),
        ([["src_ip", "src_ip"]], "duplicate"),
        ([["src_ip", "src_ip "]], "duplicate"),
        ([["src_ip", " src_ip "]], "duplicate"),
    ],
)
def test_read_header_invalid(raw_records, expected_msg):
    with pytest.raises(ValueError, match=f"(?i){expected_msg}"):
        read_header(iter(raw_records))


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


def test_iter_rows_return_ok(header, body):
    stats = Stats()
    rows = list(iter_rows(body, header, stats))
    assert len(rows) == 2
    assert rows == [
        {"date": "2026-01-10", "srcip": "101.22.32.198"},
        {"date": "2026-01-11", "srcip": "101.22.32.198"},
    ]
    assert stats == Stats(rows_read=5, empty=1, malformed=2)


def test_iter_rows_return_no_data():
    stats = Stats()
    header = ["date", "srcip"]
    records = iter([])
    rows = list(iter_rows(records, header, stats))
    assert len(rows) == 0
    assert stats == Stats(rows_read=0, empty=0, malformed=0, filtered=0, aggregated=0)


def test_iter_rows_lazy_pull():
    def trap_records():
        yield [
            "2026-01-10",
            "101.22.32.198",
        ]
        raise RuntimeError("eagerly consumed")

    header = ["date", "srcip"]
    stats = Stats()
    gen = iter_rows(trap_records(), header, stats)
    first_row = next(gen)
    assert first_row == {"date": "2026-01-10", "srcip": "101.22.32.198"}
    assert stats.rows_read == 1
    with pytest.raises(RuntimeError, match="eagerly consumed"):
        next(gen)


def test_iter_rows_blank_row():
    stats = Stats()
    header = ["date", "srcip"]
    records = iter([[]])
    rows = list(iter_rows(records, header, stats))
    assert rows == []
    assert stats == Stats(rows_read=1, empty=1)


@pytest.mark.parametrize(
    "bad_record",
    [
        ["10.10.20.30"],
        ["2026-10-01", "10.10.20.30", "443"],
    ],
)
def test_iter_rows_malformed_length(bad_record):
    stats = Stats()
    header = ["date", "srcip"]
    records = iter([bad_record])

    rows = list(iter_rows(records, header, stats))

    assert rows == []
    assert stats == Stats(rows_read=1, malformed=1)


def test_iter_rows_keep_empty_cells():
    stats = Stats()
    header = ["date", "srcip"]
    records = iter([["", "10.10.10.20"]])
    rows = list(iter_rows(records, header, stats))
    assert rows == [{"date": "", "srcip": "10.10.10.20"}]
    assert stats == Stats(rows_read=1)
