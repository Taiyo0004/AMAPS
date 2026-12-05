"""Offline unit tests for tools/recon/crawler.py URL normalization and same-origin guards."""

from tools.recon.crawler import is_same_origin, normalize_url


def test_is_same_origin_allows_matching_host_and_port() -> None:
    assert is_same_origin("http://juice-shop:3000/", "http://juice-shop:3000/rest/user/login")
    assert not is_same_origin("http://juice-shop:3000/", "https://example.com/")
    assert not is_same_origin("http://juice-shop:3000/", "http://juice-shop:8080/")


def test_normalize_url_resolves_relative_and_blocks_off_origin() -> None:
    assert (
        normalize_url("http://dvwa:80/login.php", "/vulnerabilities/sqli/")
        == "http://dvwa:80/vulnerabilities/sqli/"
    )
    assert normalize_url("http://dvwa:80/", "javascript:alert(1)") is None
    assert normalize_url("http://dvwa:80/", "mailto:admin@dvwa.local") is None
    assert normalize_url("http://dvwa:80/", "https://google.com") is None
