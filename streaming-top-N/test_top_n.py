import pytest
from top_n import read_header


def make_columns():
    return [
        "date",
        "time",
        "srcip",
        "transip",
        "srcport",
        "dstip",
        "dstport",
        "proto",
        "app",
        "action",
        "utmaction",
    ]
