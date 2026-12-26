"""Link from Alert to the Sentinel web UI: the address must be one the BROWSER can reach."""
import bridge


def test_public_url_wins():
    assert bridge.web_url("https://10.0.0.5:5050/api/v1/agent/ingest", "https://sentinel.example.com/") == "https://sentinel.example.com"


def test_origin_of_ingest_url_when_no_public_url():
    assert bridge.web_url("https://192.0.2.10:5050/api/v1/agent/ingest") == "https://192.0.2.10:5050"


def test_loopback_ingest_url_is_not_a_browser_address():
    assert bridge.web_url("http://127.0.0.1:5050/api/v1/agent/ingest") is None
    assert bridge.web_url("http://localhost:5050/x") is None


def test_loopback_public_url_is_the_users_choice():
    assert bridge.web_url("http://127.0.0.1:5050/x", "http://localhost:5050") == "http://localhost:5050"


def test_rejects_non_http_and_garbage():
    assert bridge.web_url("javascript:alert(1)") is None
    assert bridge.web_url("ftp://host/x", "file:///etc/passwd") is None
    assert bridge.web_url(None, None) is None
    assert bridge.web_url("", "") is None
