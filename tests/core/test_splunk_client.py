"""Splunk client URL normalization tests."""

import pytest

pytest.importorskip("requests", reason="Splunk optional dependency not installed")

from athf.core.splunk_client import SplunkClient


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("splunk.example.com", "https://splunk.example.com:8089"),
        ("https://splunk.example.com:8443", "https://splunk.example.com:8443"),
        ("https://splunk.example.com/services", "https://splunk.example.com:8089/services"),
        ("http://[::1]", "http://[::1]:8089"),
        ("https://splunk.example.com:", "https://splunk.example.com:8089"),
        ("https://splunk.example.com:/services", "https://splunk.example.com:8089/services"),
        ("http://[::1]:", "http://[::1]:8089"),
    ],
)
def test_normalizes_host_without_corrupting_explicit_ports(host, expected):
    assert SplunkClient(host, "token").base_url == expected


def test_rejects_malformed_port():
    with pytest.raises(ValueError, match="Invalid Splunk host URL"):
        SplunkClient("https://splunk.example.com:8443:8089", "token")
