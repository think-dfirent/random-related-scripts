import itertools

import pytest
import tracemalloc
from top_n import (
    Stats,
    TooManyKeysError,
    filter_rows,
    iter_keys,
    iter_rows,
    iter_values,
    read_header,
    top_by_count,
    top_by_value,
)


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


def test_filter_rows_match():
    stats = Stats()
    rows = iter(
        [
            {"date": "2026-01-10", "srcip": "101.22.32.198"},
            {"date": "2026-01-11", "srcip": "101.22.32.198"},
            {"date": "2026-01-11", "srcip": "101.22.32.101"},
        ]
    )
    column = "date"
    value = "2026-01-11"
    matched_rows = list(filter_rows(rows, column, value, stats))
    assert matched_rows == [
        {"date": "2026-01-11", "srcip": "101.22.32.198"},
        {"date": "2026-01-11", "srcip": "101.22.32.101"},
    ]
    assert stats == Stats(filtered=1)


def test_filter_rows_non_match():
    stats = Stats()
    rows = iter(
        [
            {"date": "2026-01-10", "srcip": "101.22.32.198"},
            {"date": "2026-01-11", "srcip": "101.22.32.198"},
            {"date": "2026-01-11", "srcip": "101.22.32.101"},
        ]
    )
    column = "date"
    value = "2026-01-12"
    matched_rows = list(filter_rows(rows, column, value, stats))
    assert matched_rows == []
    assert stats == Stats(filtered=3)


@pytest.mark.parametrize(
    "cell_value",
    [
        "2026-01-10 ",
        " 2026-01-10",
        "  2026-01-10  ",
        "\t2026-01-10\n",
    ],
)
def test_filter_rows_value_cell_is_stripped(cell_value):
    stats = Stats()
    row = {"date": cell_value, "srcip": "101.22.32.198"}

    matched_rows = list(filter_rows(iter([row]), "date", "2026-01-10", stats))

    assert matched_rows == [row]
    assert stats == Stats(filtered=0)


@pytest.mark.parametrize(
    ("cell_value", "filter_value"),
    [
        ("Deny", "deny"),
        ("deny", "DENY"),
        ("dENy", "DeNy"),
        ("straße", "STRASSE"),
    ],
)
def test_filter_rows_case_insensitive(cell_value, filter_value):
    stats = Stats()
    row = {"action": cell_value, "srcip": "101.22.32.198"}
    matched_rows = list(filter_rows(iter([row]), "action", filter_value, stats))

    assert matched_rows == [row]
    assert stats == Stats(filtered=0)


def test_filter_rows_lazy_pull():
    def trap_body():
        yield {"date": "2026-01-10", "srcip": "101.22.32.198"}
        raise RuntimeError("eagerly consumed")

    stats = Stats()
    gen = filter_rows(trap_body(), "date", "2026-01-10", stats)
    matched_row = next(gen)
    assert matched_row == {"date": "2026-01-10", "srcip": "101.22.32.198"}
    assert stats == Stats(filtered=0)
    with pytest.raises(RuntimeError, match="eagerly consumed"):
        next(gen)


def test_filter_rows_value_used_as_given():
    stats = Stats()
    rows = [{"action": "deny"}, {"action": " deny "}]
    matched_rows = list(filter_rows(iter(rows), "action", "deny ", stats))
    assert len(matched_rows) == 0
    assert stats == Stats(filtered=2)


@pytest.mark.parametrize(
    ("cell_value", "filter_value"),
    [
        ("undeny", "deny"),
        ("deny-all", "deny"),
        ("10.10.10.10", "10.10.10.1"),
    ],
)
def test_filter_rows_substring_non_match(cell_value, filter_value):
    stats = Stats()
    row = {"key": cell_value}
    matched_rows = list(filter_rows(iter([row]), "key", filter_value, stats))
    assert matched_rows == []
    assert stats == Stats(filtered=1)


def test_iter_keys_return_ok():
    stats = Stats()
    rows = [
        {"date": "2026-01-10", "srcip": "101.22.32.198"},
        {"date": "2026-01-11", "srcip": "101.22.32.198"},
        {"date": "2026-01-10", "srcip": "  "},
        {"date": "2026-01-10", "srcip": ""},
        {"date": "2026-01-10", "srcip": "10.10.10.2"},
    ]
    values = list(iter_keys(iter(rows), "srcip", stats))
    assert values == ["101.22.32.198", "101.22.32.198", "10.10.10.2"]
    assert stats == Stats(aggregated=3, malformed=2)


def test_iter_keys_stripped_cell():
    stats = Stats()
    rows = [
        {"date": "2026-01-10", "srcip": "101.22.32.198 "},
        {"date": "2026-01-11", "srcip": " 101.22.32.198 "},
    ]
    values = list(iter_keys(iter(rows), "srcip", stats))
    assert values == ["101.22.32.198", "101.22.32.198"]
    assert stats == Stats(aggregated=2)


def test_iter_keys_lazy_test():
    def trap_body():
        yield {"srcip": "101.22.32.198"}
        raise RuntimeError("eagerly consumed")

    stats = Stats()
    gen = iter_keys(trap_body(), "srcip", stats)
    value = next(gen)
    assert value == "101.22.32.198"
    assert stats == Stats(aggregated=1)
    with pytest.raises(RuntimeError, match="eagerly consumed"):
        next(gen)


def test_pipeline_stats_invariant():
    header = ["date", "srcip"]
    body = iter(
        [
            [
                "2026-01-10",
                "101.22.32.198",
            ],
            [
                "2026-01-10",
                "101.22.32.100",
            ],
            [
                "2026-01-10",
                "10:00",
                "101.22.32.198",
                "48201",
                "10.10.20.30",
            ],
            ["2026-01-10", "  "],
            [],
            [
                "2026-01-11",
                "101.22.32.198",
            ],
        ]
    )
    stats = Stats()
    rows = iter_rows(body, header, stats)
    matched_row = filter_rows(rows, "date", "2026-01-10", stats)
    values = list(iter_keys(matched_row, "srcip", stats))
    assert values == ["101.22.32.198", "101.22.32.100"]
    assert stats == Stats(rows_read=6, empty=1, malformed=2, filtered=1, aggregated=2)
    assert stats.rows_read == (
        stats.empty + stats.malformed + stats.filtered + stats.aggregated
    )


def test_iter_values_happy_path():
    stats = Stats()
    rows = [
        {"date": "2026-01-10", "bytes": "120"},
        {"date": "2026-01-11", "bytes": "0"},
        {"date": "2026-01-12", "bytes": "  "},
        {"date": "2026-01-13", "bytes": "12  "},
        {"date": "2026-01-13", "bytes": "  12  "},
        {"date": "2026-01-13", "bytes": ""},
        {"date": "2026-01-13", "bytes": "\t100\n"},
    ]
    values = list(iter_values(iter(rows), "bytes", stats))
    assert values == [
        ({"date": "2026-01-10", "bytes": "120"}, 120),
        ({"date": "2026-01-11", "bytes": "0"}, 0),
        ({"date": "2026-01-13", "bytes": "12  "}, 12),
        ({"date": "2026-01-13", "bytes": "  12  "}, 12),
        ({"date": "2026-01-13", "bytes": "\t100\n"}, 100),
    ]
    assert stats == Stats(aggregated=5, malformed=2)


def test_iter_values_numeric():
    stats = Stats()
    rows = [
        {"date": "2026-01-10", "bytes": "abc"},
        {"date": "2026-01-11", "bytes": "٤٢"},
        {"date": "2026-01-11", "bytes": "1_234"},
        {"date": "2026-01-11", "bytes": "1,234"},
        {"date": "2026-01-11", "bytes": "12.5"},
        {"date": "2026-01-11", "bytes": "+5"},
        {"date": "2026-01-11", "bytes": "125"},
        {"date": "2026-01-11", "bytes": "-5"},
    ]
    values = list(iter_values(iter(rows), "bytes", stats))
    assert values == [
        ({"date": "2026-01-11", "bytes": "+5"}, 5),
        ({"date": "2026-01-11", "bytes": "125"}, 125),
    ]
    assert stats == Stats(aggregated=2, malformed=6)


def test_iter_values_lazy_test():
    def trap_body():
        yield {"date": "2026-01-11", "bytes": "125"}
        raise RuntimeError("eagerly consumed")

    stats = Stats()
    gen = iter_values(trap_body(), "bytes", stats)
    value = next(gen)
    assert value == ({"date": "2026-01-11", "bytes": "125"}, 125)
    assert stats == Stats(aggregated=1)
    with pytest.raises(RuntimeError, match="eagerly consumed"):
        next(gen)


def test_iter_values_pipeline_stats_invariant():
    header = ["date", "bytes"]
    body = iter(
        [
            [
                "2026-01-10",
                "198",
            ],
            [
                "2026-01-10",
                "100",
            ],
            [
                "2026-01-10",
                "10:00",
                "198",
                "48201",
                "10.10.20.30",
            ],
            ["2026-01-10", "  "],
            [],
            [
                "2026-01-11",
                "198",
            ],
        ]
    )
    stats = Stats()
    rows = iter_rows(body, header, stats)
    matched_row = filter_rows(rows, "date", "2026-01-10", stats)
    values = list(iter_values(matched_row, "bytes", stats))
    assert values == [
        (
            {
                "date": "2026-01-10",
                "bytes": "198",
            },
            198,
        ),
        (
            {
                "date": "2026-01-10",
                "bytes": "100",
            },
            100,
        ),
    ]
    assert stats == Stats(rows_read=6, empty=1, aggregated=2, malformed=2, filtered=1)
    assert stats.rows_read == (
        stats.empty + stats.malformed + stats.filtered + stats.aggregated
    )


def test_top_by_count_happy_path():
    keys = iter(
        [
            "10.10.10.3",
            "10.10.10.1",
            "10.10.10.1",
            "10.10.10.2",
            "10.10.10.1",
            "10.10.10.2",
            "10.10.10.2",
            "10.10.10.1",
            "10.10.10.3",
            "10.10.10.4",
        ]
    )
    result = top_by_count(keys, 3)
    assert result == [
        ("10.10.10.1", 4),
        ("10.10.10.2", 3),
        ("10.10.10.3", 2),
    ]


def test_top_by_count_empty_input():
    keys = iter([])
    assert top_by_count(keys, 5) == []


def test_top_by_count_tie_breaking():
    keys = iter(
        [
            "192.168.1.1",
            "9.0.0.1",
            "10.10.10.1",
            "192.168.1.1",
            "9.0.0.1",
            "10.0.0.1",
        ]
    )
    assert top_by_count(keys, 2) == [
        ("192.168.1.1", 2),
        ("9.0.0.1", 2),
    ]


@pytest.mark.parametrize(
    (
        "test_n",
        "expected_result",
    ),
    [
        (0, []),
        (
            1,
            [
                ("10.10.10.1", 3),
            ],
        ),
        (
            4,
            [
                ("10.10.10.1", 3),
                ("10.10.10.2", 3),
                ("10.10.10.3", 1),
            ],
        ),
    ],
)
def test_top_by_count_n(test_n, expected_result):
    keys = iter(
        [
            "10.10.10.2",
            "10.10.10.1",
            "10.10.10.1",
            "10.10.10.3",
            "10.10.10.2",
            "10.10.10.1",
            "10.10.10.2",
        ]
    )
    assert top_by_count(keys, test_n) == expected_result


@pytest.mark.parametrize(
    ("n", "max_keys", "expected_msg"),
    [
        (-1, 10, "n must be >= 0"),
        (-10, 10, "n must be >= 0"),
        (5, 0, "max_keys must be > 0"),
        (5, -1, "max_keys must be > 0"),
        (0, 0, "max_keys must be > 0"),
    ],
)
def test_top_by_count_invalid_args(n: int, max_keys: int, expected_msg: str) -> None:
    def trap():
        raise RuntimeError("should not consume")
        yield "never"

    with pytest.raises(ValueError, match=expected_msg):
        top_by_count(trap(), n, max_keys)


@pytest.mark.parametrize(
    ("n", "max_keys", "expected_result"),
    [
        pytest.param(
            3,
            3,
            [
                ("10.10.10.1", 3),
                ("10.10.10.2", 3),
                ("10.10.10.3", 1),
            ],
            id="n=max_keys = distinct key -> return top n result",
        ),
        pytest.param(
            4,
            3,
            [
                ("10.10.10.1", 3),
                ("10.10.10.2", 3),
                ("10.10.10.3", 1),
            ],
            id="n> max_keys= distinct keys-> return top max_keys results",
        ),
    ],
)
def test_top_by_count_accepted_max_keys(n, max_keys, expected_result):
    keys = iter(
        [
            "10.10.10.2",
            "10.10.10.1",
            "10.10.10.1",
            "10.10.10.3",
            "10.10.10.2",
            "10.10.10.1",
            "10.10.10.2",
        ]
    )
    assert top_by_count(keys, n, max_keys) == expected_result


def test_top_by_count_n_zero_short_circuits():
    def trap():
        raise RuntimeError("should not consume")
        yield "never"

    assert top_by_count(trap(), 0) == []


def test_top_by_count_invalid_max_keys():
    """Distinct keys > max_keys"""
    keys = iter(
        [
            "10.10.10.2",
            "10.10.10.1",
            "10.10.10.1",
            "10.10.10.3",
            "10.10.10.2",
            "10.10.10.1",
            "10.10.10.2",
        ]
    )
    with pytest.raises(TooManyKeysError):
        top_by_count(keys, 3, 2)


def test_top_by_count_infinite_generator_fail():
    """Fast fail on infinite generator"""
    keys = (f"10.10.0.{i}" for i in itertools.count())
    with pytest.raises(TooManyKeysError):
        top_by_count(keys, 4, max_keys=5)


def test_top_by_value_happy_path():
    items = [
        ({"srcip": "10.0.0.1", "bytes": "120"}, 120),
        ({"srcip": "10.0.0.2", "bytes": "950"}, 950),
        ({"srcip": "10.0.0.3", "bytes": "300"}, 300),
        ({"srcip": "10.0.0.2", "bytes": "1000"}, 1000),
    ]
    result = top_by_value(items=iter(items), n=3, key=lambda item: item[1])
    assert result == [
        ({"srcip": "10.0.0.2", "bytes": "1000"}, 1000),
        ({"srcip": "10.0.0.2", "bytes": "950"}, 950),
        ({"srcip": "10.0.0.3", "bytes": "300"}, 300),
    ]


def test_top_by_value_empty_input():
    items = []
    assert top_by_value(iter(items), n=10, key=lambda item: item[1]) == []


def test_top_by_value_n_less_than_zero():
    def trap() -> list[tuple[dict[str, str], int]]:
        raise RuntimeError("should not consume")
        yield "never reach"

    with pytest.raises(ValueError, match="n must be >= 0"):
        top_by_value(trap(), n=-1, key=lambda item: item[1])


def test_top_by_value_n_equal_zero():
    def trap() -> list[tuple[dict[str, str], int]]:
        raise RuntimeError("should not consume")
        yield "never reach"

    assert top_by_value(trap(), n=0, key=lambda item: item[1]) == []


def test_top_by_value_first_seen_win():
    items = [
        ({"srcip": "10.0.0.9", "bytes": "200"}, 200),
        ({"srcip": "10.0.0.3", "bytes": "300"}, 300),
        ({"srcip": "10.0.0.1", "bytes": "950"}, 950),
        ({"srcip": "10.0.0.2", "bytes": "1000"}, 1000),
    ]
    result = top_by_value(items=iter(items), n=2, key=lambda item: item[1])
    assert result == [
        ({"srcip": "10.0.0.2", "bytes": "1000"}, 1000),
        ({"srcip": "10.0.0.1", "bytes": "950"}, 950),
    ]


@pytest.mark.parametrize(
    ("n", "expected_result"),
    [
        (
            5,
            [
                ({"srcip": "10.0.0.1", "bytes": "1000"}, 1000),
                ({"srcip": "10.0.0.2", "bytes": "1000"}, 1000),
                ({"srcip": "10.0.0.2", "bytes": "950"}, 950),
                ({"srcip": "10.0.0.3", "bytes": "300"}, 300),
            ],
        ),
        (
            1,
            [
                ({"srcip": "10.0.0.1", "bytes": "1000"}, 1000),
            ],
        ),
    ],
)
def test_top_by_value_n_value(n, expected_result):
    items = iter(
        [
            ({"srcip": "10.0.0.1", "bytes": "1000"}, 1000),
            ({"srcip": "10.0.0.3", "bytes": "300"}, 300),
            ({"srcip": "10.0.0.2", "bytes": "950"}, 950),
            ({"srcip": "10.0.0.2", "bytes": "1000"}, 1000),
        ]
    )
    result = top_by_value(items=items, n=n, key=lambda item: item[1])
    assert result == expected_result


def test_top_by_value_preserves_T():
    items = [
        ({"srcip": "10.0.0.1", "bytes": "1000"}, 1000),
    ]
    result = top_by_value(items=iter(items), n=1, key=lambda item: item[1])
    assert isinstance(result, list)
    assert result is items
    assert len(result) == 1


def test_top_by_value_bounded_memory():
    def measure_peak(count: int) -> int:
        tracemalloc.start()
        try:
            items = (({"id": f"row-{i}"}, i) for i in range(count))
            result = top_by_value(items, n=10, key=lambda pair: pair[1])
            assert len(result) == 10
            _, peak = tracemalloc.get_traced_memory()
            return peak
        finally:
            tracemalloc.stop()

    peak_10k = measure_peak(10_000)
    peak_100k = measure_peak(100_000)
    assert peak_100k < 2 * peak_10k, (
        f"Expected bounded memory: peak_100k={peak_100k:,} B, "
        f"peak_10k={peak_10k:,} B"
    )
