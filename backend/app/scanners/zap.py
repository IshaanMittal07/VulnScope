"""OWASP ZAP adapter: talks to the ZAP daemon API; passive baseline scan by default.

ZAP runs as its own Compose service. For each scan the adapter starts a fresh ZAP session,
crawls the target with the traditional spider (only inside the target's own address: subtree
only, no other sites), waits for ZAP's passive scanner to finish reading every response, and
collects the alerts. There is no active scan: ZAP only looks at what the site sends back.
"""

import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx

from app.config import get_settings
from app.models.enums import TargetType
from app.scanners.base import RawFinding, Scanner, ScanOutcome, ScanTarget, ScanTimeoutError
from app.scanners.registry import register

SPIDER_MAX_MINUTES = 3
POLL_SECONDS = 2.0
ALERT_PAGE_SIZE = 500
MAX_ALERTS = 2000  # a site can raise the same alert on thousands of pages; keep it bounded
MAX_EVIDENCE = 2000  # evidence can be a whole <script> block from the page


class ZapError(Exception):
    """ZAP is unreachable, refused the API key, or answered with an error."""


class ZapClient:
    """A minimal client for ZAP's JSON API (http://zap:8080/JSON/<component>/<type>/<name>/)."""

    def __init__(self, base_url: str, api_key: str, http: httpx.Client | None = None) -> None:
        self._base = base_url.rstrip("/")
        self._key = api_key
        self._http = http or httpx.Client(timeout=30, trust_env=False)

    def call(self, component: str, kind: str, name: str, **params: str) -> dict[str, Any]:
        url = f"{self._base}/JSON/{component}/{kind}/{name}/"
        try:
            response = self._http.get(url, params={**params, "apikey": self._key})
        except httpx.HTTPError as exc:
            raise ZapError(f"ZAP unreachable at {self._base}: {type(exc).__name__}") from exc
        if response.status_code != 200:
            # ZAP's own error text, never the request (it carries the API key).
            detail = response.json().get("message", "") if _is_json(response) else ""
            raise ZapError(f"ZAP {component}/{name} answered {response.status_code} {detail}")
        body: dict[str, Any] = response.json()
        return body


def _is_json(response: httpx.Response) -> bool:
    return str(response.headers.get("content-type", "")).startswith("application/json")


@register
class Zap(Scanner):
    name = "zap"
    timeout_seconds = 1200

    def __init__(
        self,
        client: ZapClient | None = None,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._client = client
        self._clock = clock
        self._sleep = sleep

    def applies_to(self, target: ScanTarget) -> bool:
        return target.url is not None and target.target_type in {
            TargetType.URL,
            TargetType.DOMAIN,
        }

    def command(self, target: ScanTarget, workdir: Path) -> list[str]:
        raise NotImplementedError("ZAP is driven through its API, not a command line")

    def parse(self, target: ScanTarget, workdir: Path) -> list[RawFinding]:
        raise NotImplementedError("ZAP alerts come from its API; see parse_alerts()")

    def client(self) -> ZapClient:
        if self._client is None:
            settings = get_settings()
            key = settings.zap_api_key.get_secret_value()
            if not key:
                raise ZapError("ZAP_API_KEY is not set; run make up to generate it")
            self._client = ZapClient(settings.zap_api_url, key)
        return self._client

    def run(self, target: ScanTarget, workdir: Path) -> ScanOutcome:
        if target.url is None:
            raise ValueError("zap needs a web address")
        zap = self.client()
        deadline = self._clock() + self.timeout_seconds

        zap.call("core", "action", "newSession", overwrite="true")  # nothing from earlier scans
        zap.call("core", "action", "accessUrl", url=target.url, followRedirects="false")
        zap.call("spider", "action", "setOptionMaxDuration", Integer=str(SPIDER_MAX_MINUTES))
        started = zap.call(
            "spider", "action", "scan", url=target.url, recurse="true", subtreeOnly="true"
        )
        scan_id = str(started["scan"])
        self._wait(
            deadline,
            lambda: zap.call("spider", "view", "status", scanId=scan_id)["status"] == "100",
        )
        self._wait(
            deadline,
            lambda: zap.call("pscan", "view", "recordsToScan")["recordsToScan"] == "0",
        )

        alerts: list[dict[str, Any]] = []
        while len(alerts) < MAX_ALERTS:
            page = zap.call(
                "core",
                "view",
                "alerts",
                baseurl=target.url,
                start=str(len(alerts)),
                count=str(ALERT_PAGE_SIZE),
            )["alerts"]
            alerts.extend(page)
            if len(page) < ALERT_PAGE_SIZE:
                break
        findings = parse_alerts(alerts[:MAX_ALERTS])
        summary = f"{len(findings)} alerts from ZAP's passive scan of {target.url}"
        return ScanOutcome(exit_code=0, ok=True, findings=findings, output_excerpt=summary)

    def _wait(self, deadline: float, done: Callable[[], bool]) -> None:
        while not done():
            if self._clock() >= deadline:
                raise ScanTimeoutError(f"zap exceeded its {self.timeout_seconds}s timeout")
            self._sleep(POLL_SECONDS)


def parse_alerts(alerts: list[dict[str, Any]]) -> list[RawFinding]:
    return [_finding(alert) for alert in alerts]


def _finding(alert: dict[str, Any]) -> RawFinding:
    cwe = str(alert.get("cweid", ""))
    references = [line for line in str(alert.get("reference", "")).splitlines() if line.strip()]
    data = {
        "plugin_id": alert.get("pluginId"),
        "alert_ref": alert.get("alertRef"),
        "confidence": alert.get("confidence"),
        "param": alert.get("param"),
        "method": alert.get("method"),
        "wasc_id": alert.get("wascid"),
        "solution": alert.get("solution"),
        "references": references,
        "tags": alert.get("tags") or {},
    }
    return RawFinding(
        scanner="zap",
        title=str(alert.get("alert") or alert.get("name") or "ZAP alert"),
        severity=str(alert.get("risk", "unknown")).lower(),  # informational/low/medium/high
        location=str(alert.get("url", "")),
        description=str(alert.get("description", "")).strip(),
        evidence=str(alert.get("evidence") or "")[:MAX_EVIDENCE] or None,
        cwe_ids=(f"CWE-{cwe}",) if cwe.isdigit() and cwe != "0" else (),
        data={key: value for key, value in data.items() if value not in (None, "", [], {})},
    )
