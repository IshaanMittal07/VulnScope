"""ZAP adapter: parsing real alerts (saved fixture) and driving a fake ZAP API. No ZAP needed.

The fake is an httpx.MockTransport that answers the same JSON API paths as the real daemon.
Fixture: juice_shop_alerts.json is two alerts of each kind from a live passive scan of the lab's
Juice Shop with the adapter's settings.
"""

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest

from app.config import get_settings
from app.models.enums import TargetType
from app.scanners import zap as zap_module
from app.scanners.base import ScanTarget, ScanTimeoutError
from app.scanners.zap import (
    ALERT_PAGE_SIZE,
    MAX_ALERTS,
    MAX_EVIDENCE,
    Zap,
    ZapClient,
    ZapError,
    parse_alerts,
)

FIXTURE = Path(__file__).parent / "fixtures" / "zap" / "juice_shop_alerts.json"
JUICE_SHOP = "http://juice-shop:3000"
API_KEY = "test-key-not-secret"


def alerts_fixture() -> list[dict[str, Any]]:
    alerts: list[dict[str, Any]] = json.loads(FIXTURE.read_text())
    return alerts


def web_target(url: str | None = JUICE_SHOP, kind: TargetType = TargetType.URL) -> ScanTarget:
    return ScanTarget(kind, url or "10.0.0.5", "juice-shop", 3000, url)


class FakeZap:
    """Answers ZAP API calls and records them. The spider and passive scan finish after a few
    polls; alerts are served in pages, like the real API."""

    def __init__(self, alerts: list[dict[str, Any]], polls_until_done: int = 2) -> None:
        self.alerts = alerts
        self.polls_left = {"spider": polls_until_done, "pscan": polls_until_done}
        self.calls: list[tuple[str, dict[str, str]]] = []

    def handle(self, request: httpx.Request) -> httpx.Response:
        params = dict(request.url.params)
        name = request.url.path.removeprefix("/JSON/").rstrip("/")
        self.calls.append((name, params))
        if params.get("apikey") != API_KEY:
            return httpx.Response(403, json={"code": "bad_api_key", "message": "Bad API key"})
        if name == "spider/action/scan":
            return httpx.Response(200, json={"scan": "7"})
        if name == "spider/view/status":
            return httpx.Response(200, json={"status": self._progress("spider", "100", "40")})
        if name == "pscan/view/recordsToScan":
            return httpx.Response(200, json={"recordsToScan": self._progress("pscan", "0", "12")})
        if name == "core/view/alerts":
            start, count = int(params["start"]), int(params["count"])
            return httpx.Response(200, json={"alerts": self.alerts[start : start + count]})
        return httpx.Response(200, json={"Result": "OK"})

    def _progress(self, stage: str, done: str, busy: str) -> str:
        if self.polls_left[stage] <= 0:
            return done
        self.polls_left[stage] -= 1
        return busy

    def names(self) -> list[str]:
        return [name for name, _ in self.calls]

    def params(self, name: str) -> dict[str, str]:
        return next(params for called, params in self.calls if called == name)


class FakeClock:
    def __init__(self) -> None:
        self.now = 0.0
        self.sleeps: list[float] = []

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


def scanner_for(fake: FakeZap, clock: FakeClock | None = None, key: str = API_KEY) -> Zap:
    http = httpx.Client(transport=httpx.MockTransport(fake.handle))
    clock = clock or FakeClock()
    return Zap(client=ZapClient("http://zap:8080/", key, http), clock=clock, sleep=clock.sleep)


def run(scanner: Zap, target: ScanTarget | None = None) -> Any:
    return scanner.run(target or web_target(), Path("/nonexistent"))


# --- parsing the real fixture -----------------------------------------------------------------


def test_parses_the_juice_shop_alerts() -> None:
    findings = parse_alerts(alerts_fixture())

    assert [f.title for f in findings] == [
        "Cross-Domain Misconfiguration",
        "Cross-Domain Misconfiguration",
        "Content Security Policy (CSP) Header Not Set",
        "Content Security Policy (CSP) Header Not Set",
        "Modern Web Application",
        "Modern Web Application",
    ]
    cors = findings[0]
    assert cors.scanner == "zap"
    assert cors.severity == "medium"
    assert cors.location == "http://juice-shop:3000/assets/public/favicon_js.ico"
    assert cors.evidence == "Access-Control-Allow-Origin: *"
    assert cors.cwe_ids == ("CWE-264",)
    assert cors.description.startswith("Web browser data loading may be possible")
    assert cors.data["plugin_id"] == "10098"
    assert cors.data["confidence"] == "Medium"
    assert cors.data["method"] == "GET"
    assert cors.data["solution"]
    assert all(ref.startswith("http") for ref in cors.data["references"])


def test_informational_alerts_keep_their_severity_and_have_no_cwe() -> None:
    modern = parse_alerts(alerts_fixture())[-1]

    assert modern.severity == "informational"
    assert modern.cwe_ids == ()  # ZAP reports cweid -1 when there is none


def test_empty_fields_are_left_out() -> None:
    csp = parse_alerts(alerts_fixture())[2]

    assert csp.evidence is None  # ZAP sends "" when the alert has no evidence
    assert "param" not in csp.data


def test_missing_fields_do_not_crash() -> None:
    (finding,) = parse_alerts([{"name": "Bare Alert"}])

    assert finding.title == "Bare Alert"
    assert finding.severity == "unknown"
    assert finding.location == ""
    assert finding.evidence is None
    assert finding.cwe_ids == ()
    assert finding.data == {}


@pytest.mark.parametrize("cwe", ["0", "-1", "", "abc"])
def test_cwe_ids_only_for_real_cwe_numbers(cwe: str) -> None:
    (finding,) = parse_alerts([{"alert": "x", "cweid": cwe}])

    assert finding.cwe_ids == ()


def test_long_evidence_is_cut() -> None:
    (finding,) = parse_alerts([{"alert": "x", "evidence": "a" * (MAX_EVIDENCE + 500)}])

    assert finding.evidence == "a" * MAX_EVIDENCE


# --- which targets ------------------------------------------------------------------------------


def test_applies_to_web_addresses_only() -> None:
    scanner = Zap()

    assert scanner.applies_to(web_target())
    assert scanner.applies_to(web_target("https://example.com", TargetType.DOMAIN))
    assert not scanner.applies_to(web_target(None, TargetType.IP))
    assert not scanner.applies_to(web_target("https://github.com/a/b", TargetType.REPO))


def test_registered_with_the_other_scanners(monkeypatch: pytest.MonkeyPatch) -> None:
    from app.scanners import registry

    monkeypatch.setattr(registry, "_SCANNERS", {})
    registry.register(Zap)

    assert [s.name for s in registry.all_scanners()] == ["zap"]


# --- driving the API ----------------------------------------------------------------------------


def test_runs_a_passive_baseline_in_order() -> None:
    fake = FakeZap(alerts_fixture())

    outcome = run(scanner_for(fake))

    assert outcome.ok and outcome.exit_code == 0
    assert len(outcome.findings) == 6
    assert outcome.output_excerpt == f"6 alerts from ZAP's passive scan of {JUICE_SHOP}"
    names = fake.names()
    assert names[:4] == [
        "core/action/newSession",
        "core/action/accessUrl",
        "spider/action/setOptionMaxDuration",
        "spider/action/scan",
    ]
    assert names[-1] == "core/view/alerts"
    assert fake.params("core/action/newSession")["overwrite"] == "true"  # no old alerts
    # Polled until done: two busy answers, then done, for both the spider and the passive scan.
    assert names.count("spider/view/status") == 3
    assert names.count("pscan/view/recordsToScan") == 3
    assert names.index("pscan/view/recordsToScan") > names.index("spider/view/status")


def test_never_starts_an_active_scan() -> None:
    fake = FakeZap(alerts_fixture())

    run(scanner_for(fake))

    assert not any(name.startswith("ascan/") for name in fake.names())


def test_spider_stays_inside_the_target() -> None:
    fake = FakeZap([])

    run(scanner_for(fake))

    spider = fake.params("spider/action/scan")
    assert spider["url"] == JUICE_SHOP
    assert spider["subtreeOnly"] == "true"
    assert fake.params("core/view/alerts")["baseurl"] == JUICE_SHOP
    assert fake.params("spider/view/status")["scanId"] == "7"


def test_every_call_sends_the_api_key() -> None:
    fake = FakeZap([])

    run(scanner_for(fake))

    assert all(params["apikey"] == API_KEY for _, params in fake.calls)


def test_alerts_are_fetched_page_by_page() -> None:
    alerts = [{"alert": f"a{i}", "risk": "Low"} for i in range(ALERT_PAGE_SIZE + 3)]
    fake = FakeZap(alerts)

    outcome = run(scanner_for(fake))

    assert len(outcome.findings) == ALERT_PAGE_SIZE + 3
    pages = [params["start"] for name, params in fake.calls if name == "core/view/alerts"]
    assert pages == ["0", str(ALERT_PAGE_SIZE)]


def test_alert_count_is_capped() -> None:
    fake = FakeZap([{"alert": "same", "risk": "Low"}] * (MAX_ALERTS + ALERT_PAGE_SIZE * 2))

    outcome = run(scanner_for(fake))

    assert len(outcome.findings) == MAX_ALERTS
    assert fake.names().count("core/view/alerts") == MAX_ALERTS // ALERT_PAGE_SIZE


def test_alert_cap_holds_when_pages_overshoot_it(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(zap_module, "ALERT_PAGE_SIZE", 300)  # 7 pages = 2100 > MAX_ALERTS
    fake = FakeZap([{"alert": "same", "risk": "Low"}] * (MAX_ALERTS * 2))

    outcome = run(scanner_for(fake))

    assert len(outcome.findings) == MAX_ALERTS


def test_polls_with_a_pause() -> None:
    clock = FakeClock()

    run(scanner_for(FakeZap([]), clock))

    assert clock.sleeps == [zap_module.POLL_SECONDS] * 4


def test_times_out_when_the_spider_never_finishes() -> None:
    clock = FakeClock()
    scanner = scanner_for(FakeZap([], polls_until_done=10**9), clock)

    with pytest.raises(ScanTimeoutError, match="1200s"):
        run(scanner)
    assert clock.now >= Zap.timeout_seconds


def test_a_wrong_api_key_fails_without_echoing_it() -> None:
    scanner = scanner_for(FakeZap([]), key="wrong-key-123")

    with pytest.raises(ZapError) as error:
        run(scanner)

    assert "403" in str(error.value) and "Bad API key" in str(error.value)
    assert "wrong-key-123" not in str(error.value)


def test_unreachable_zap_is_a_clear_error() -> None:
    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    http = httpx.Client(transport=httpx.MockTransport(refuse))
    scanner = Zap(client=ZapClient("http://zap:8080", API_KEY, http))

    with pytest.raises(ZapError, match="ZAP unreachable at http://zap:8080: ConnectError"):
        run(scanner)


def test_non_json_error_responses_are_handled() -> None:
    http = httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(502, text="bad")))
    scanner = Zap(client=ZapClient("http://zap:8080", API_KEY, http))

    with pytest.raises(ZapError, match="answered 502"):
        run(scanner)


def test_needs_a_web_address() -> None:
    with pytest.raises(ValueError, match="web address"):
        run(scanner_for(FakeZap([])), web_target(None, TargetType.IP))


@pytest.mark.parametrize("method", ["command", "parse"])
def test_has_no_command_line(method: str) -> None:
    call: Callable[..., Any] = getattr(Zap(), method)

    with pytest.raises(NotImplementedError):
        call(web_target(), Path("/nonexistent"))


# --- settings -----------------------------------------------------------------------------------


def test_refuses_to_run_without_an_api_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ZAP_API_KEY", "")
    get_settings.cache_clear()
    try:
        with pytest.raises(ZapError, match="ZAP_API_KEY is not set"):
            Zap().client()
    finally:
        get_settings.cache_clear()


def test_builds_its_client_from_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ZAP_API_KEY", "from-env")
    monkeypatch.setenv("ZAP_API_URL", "http://zap.test:9090")
    get_settings.cache_clear()
    try:
        client = Zap().client()
    finally:
        get_settings.cache_clear()

    assert client._base == "http://zap.test:9090"
    assert client._key == "from-env"


def test_api_key_is_hidden_in_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ZAP_API_KEY", "super-secret-value")
    get_settings.cache_clear()
    try:
        settings = get_settings()
    finally:
        get_settings.cache_clear()

    assert "super-secret-value" not in repr(settings)
    assert settings.zap_api_key.get_secret_value() == "super-secret-value"
