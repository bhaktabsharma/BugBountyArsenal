"""DOM XSS Detection Engine.

Detects potential source → sink flows by:
  1. Static analysis: scanning the page's JavaScript for known source/sink APIs
  2. Dynamic analysis: injecting a unique payload into sources and watching
     if it reaches a dangerous sink in a real browser

Sources (where attacker-controlled data may enter the DOM):
  location.search, location.hash, location.href, document.URL,
  document.referrer, window.name, postMessage, URLSearchParams,
  localStorage/sessionStorage

Sinks (where attacker-controlled data can execute if unsanitized):
  innerHTML, outerHTML, insertAdjacentHTML, document.write/writeln,
  eval, Function(), setTimeout(string), setInterval(string),
  jquery $.html/$.append/$.prepend, location.href = ..., src = ...

The engine does NOT report DOM XSS merely because a dangerous sink exists
in the page — it must trace a plausible source → sink path and confirm
browser execution using a unique harmless execution marker.
"""
from __future__ import annotations

import re
import uuid
import logging
from dataclasses import dataclass, field
from typing import Optional

logger = logging.getLogger(__name__)

# ---- Source patterns -------------------------------------------------------
# Each entry: (source_name, regex that matches reading the source in JS)
SOURCE_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("location.search",    re.compile(r"location\.search", re.I)),
    ("location.hash",      re.compile(r"location\.hash", re.I)),
    ("location.href",      re.compile(r"location\.href", re.I)),
    ("document.URL",       re.compile(r"document\.URL\b", re.I)),
    ("document.referrer",  re.compile(r"document\.referrer", re.I)),
    ("URLSearchParams",    re.compile(r"URLSearchParams", re.I)),
    ("window.name",        re.compile(r"window\.name\b", re.I)),
    ("postMessage",        re.compile(r"addEventListener\s*\(\s*['\"]message['\"]", re.I)),
    ("localStorage",       re.compile(r"localStorage\.getItem|localStorage\[", re.I)),
    ("sessionStorage",     re.compile(r"sessionStorage\.getItem|sessionStorage\[", re.I)),
    ("document.cookie",    re.compile(r"document\.cookie", re.I)),
]

# ---- Sink patterns ---------------------------------------------------------
SINK_PATTERNS: list[tuple[str, re.Pattern, str]] = [
    # (sink_name, pattern, risk)  risk: critical | high | medium
    ("innerHTML",           re.compile(r"\.innerHTML\s*=", re.I),                  "critical"),
    ("outerHTML",           re.compile(r"\.outerHTML\s*=", re.I),                  "critical"),
    ("insertAdjacentHTML",  re.compile(r"\.insertAdjacentHTML\s*\(", re.I),        "critical"),
    ("document.write",      re.compile(r"document\.write\s*\(", re.I),             "critical"),
    ("document.writeln",    re.compile(r"document\.writeln\s*\(", re.I),           "critical"),
    ("eval",                re.compile(r"\beval\s*\(", re.I),                      "critical"),
    ("Function()",          re.compile(r"\bFunction\s*\(", re.I),                  "critical"),
    ("setTimeout(str)",     re.compile(r"setTimeout\s*\(\s*['\"`]", re.I),         "high"),
    ("setInterval(str)",    re.compile(r"setInterval\s*\(\s*['\"`]", re.I),        "high"),
    ("$.html()",            re.compile(r"\$\s*\([^)]+\)\s*\.html\s*\(", re.I),     "critical"),
    ("$.append()",          re.compile(r"\$\s*\([^)]+\)\s*\.append\s*\(", re.I),   "high"),
    ("$.prepend()",         re.compile(r"\$\s*\([^)]+\)\s*\.prepend\s*\(", re.I),  "high"),
    ("$.after()",           re.compile(r"\$\s*\([^)]+\)\s*\.after\s*\(", re.I),    "high"),
    ("location.href=",      re.compile(r"location\.href\s*=", re.I),               "high"),
    ("location assign",     re.compile(r"location\.assign\s*\(", re.I),            "high"),
    ("location replace",    re.compile(r"location\.replace\s*\(", re.I),           "high"),
    ("src=",                re.compile(r"\.\s*src\s*=", re.I),                     "medium"),
    ("setAttribute",        re.compile(r"\.setAttribute\s*\(\s*['\"](?:src|href|onclick|onerror)", re.I), "high"),
    ("createContextualFragment", re.compile(r"createContextualFragment\s*\(", re.I), "critical"),
]


@dataclass
class DomSource:
    name: str
    evidence_line: str
    line_number: int


@dataclass
class DomSink:
    name: str
    risk: str          # critical | high | medium
    evidence_line: str
    line_number: int


@dataclass
class DomFlow:
    """A potential source → sink data flow detected in the page's JavaScript."""
    source: DomSource
    sink: DomSink
    url: str
    confidence: str    # possible | likely | confirmed
    notes: str = ""


@dataclass
class DomAnalysisResult:
    url: str
    sources_found: list[DomSource] = field(default_factory=list)
    sinks_found: list[DomSink] = field(default_factory=list)
    flows: list[DomFlow] = field(default_factory=list)
    browser_executed: bool = False
    execution_marker: Optional[str] = None
    screenshot_path: Optional[str] = None
    error: Optional[str] = None

    @property
    def has_potential_flow(self) -> bool:
        return bool(self.flows)

    @property
    def risk_level(self) -> str:
        if self.browser_executed:
            return "confirmed"
        if any(f.sink.risk == "critical" for f in self.flows):
            return "high"
        if self.flows:
            return "medium"
        if self.sinks_found:
            return "low"
        return "none"


def analyze_static(url: str, body: str) -> DomAnalysisResult:
    """Static analysis only — fast, no browser required.

    Scans the page source for known source/sink patterns and builds a list
    of potential flows. Does NOT confirm execution — use `analyze_with_browser`
    for that.
    """
    result = DomAnalysisResult(url=url)
    lines = body.splitlines()

    # Find sources
    for source_name, pattern in SOURCE_PATTERNS:
        for i, line in enumerate(lines, 1):
            if pattern.search(line):
                result.sources_found.append(DomSource(
                    name=source_name,
                    evidence_line=line.strip()[:200],
                    line_number=i,
                ))
                break  # one instance per source type is enough

    # Find sinks
    for sink_name, pattern, risk in SINK_PATTERNS:
        for i, line in enumerate(lines, 1):
            if pattern.search(line):
                result.sinks_found.append(DomSink(
                    name=sink_name, risk=risk,
                    evidence_line=line.strip()[:200],
                    line_number=i,
                ))
                break

    # Build potential flows: every (source, sink) pair where both exist
    for source in result.sources_found:
        for sink in result.sinks_found:
            confidence = "likely" if sink.risk == "critical" else "possible"
            result.flows.append(DomFlow(
                source=source, sink=sink, url=url, confidence=confidence,
                notes=f"Source at line {source.line_number}, sink at line {sink.line_number}",
            ))

    return result


async def analyze_with_browser(
    url: str, param: str, browser_config, screenshot_dir: str = "screenshots"
) -> DomAnalysisResult:
    """Dynamic browser-based DOM XSS confirmation.

    Injects a unique execution marker into `param` via the URL hash and
    query string (both common DOM XSS entry points), then checks whether
    the marker reaches any dangerous sink and triggers JS execution.

    This is separate from the main reflected-XSS browser validator —
    DOM XSS requires navigating to a URL where the payload is in a
    source (location.hash / location.search), not in the server response.
    """
    result = DomAnalysisResult(url=url)
    marker = f"xssdom{uuid.uuid4().hex[:8]}"

    try:
        from playwright.async_api import async_playwright
        from pathlib import Path

        # Probe payloads targeting DOM sinks via the URL
        probes = [
            # innerHTML/document.write via query string
            (f"{url}{'&' if '?' in url else '?'}{param}=<img src=x onerror=\"window['{marker}']=1\">",
             "Query string → innerHTML/document.write"),
            # innerHTML via fragment (#hash)
            (f"{url}#{param}=<img src=x onerror=\"window['{marker}']=1\">",
             "Fragment → innerHTML"),
        ]

        async with async_playwright() as p:
            browser_type = getattr(p, browser_config.browser)
            launch_opts = {"headless": browser_config.headless}
            browser = await browser_type.launch(**launch_opts)
            try:
                for probe_url, probe_desc in probes:
                    context = await browser.new_context()
                    page = await context.new_page()

                    # Hook the execution marker before navigation
                    await page.add_init_script(f"window['{marker}'] = false;")
                    console_msgs = []
                    page.on("console", lambda msg: console_msgs.append(msg.text))

                    try:
                        await page.goto(probe_url, wait_until="networkidle", timeout=10000)
                        await page.wait_for_timeout(1500)
                        executed = await page.evaluate(f"window['{marker}']")

                        if executed:
                            result.browser_executed = True
                            result.execution_marker = marker
                            # Take screenshot
                            Path(screenshot_dir).mkdir(parents=True, exist_ok=True)
                            ss_path = str(Path(screenshot_dir) / f"dom_{marker[:8]}.png")
                            try:
                                await page.screenshot(path=ss_path)
                                result.screenshot_path = ss_path
                            except Exception:
                                pass
                            result.flows.append(DomFlow(
                                source=DomSource(name="url_parameter", evidence_line=probe_url[:200], line_number=0),
                                sink=DomSink(name="innerHTML/eval (confirmed)", risk="critical",
                                              evidence_line=probe_desc, line_number=0),
                                url=probe_url, confidence="confirmed",
                                notes=f"Execution marker {marker} observed in browser",
                            ))
                            await context.close()
                            break
                    except Exception as e:
                        logger.debug(f"DOM probe failed for {probe_url}: {e}")
                    finally:
                        await context.close()
            finally:
                await browser.close()

    except Exception as e:
        result.error = str(e)
        logger.warning(f"DOM XSS browser analysis failed for {url}: {e}")

    return result
