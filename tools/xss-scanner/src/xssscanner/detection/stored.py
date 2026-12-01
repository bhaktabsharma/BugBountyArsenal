"""Stored XSS Workflow Engine.

Implements the submit → wait → navigate → confirm pipeline for stored XSS:

  1. Submit:   Inject a unique marker payload via a configurable HTTP action
               (POST to a comment/message/profile endpoint)
  2. Confirm:  Verify the submission was accepted (status code / body check)
  3. Navigate: Fetch or browser-navigate to the view endpoint where the
               stored content renders
  4. Discover: Check whether the marker is present and unescaped in the
               rendered output
  5. Validate: If marker found, use the browser to confirm JS execution

Workflows are defined as plain dicts / YAML — nothing is hardcoded for a
specific application. A workflow definition looks like:

    {
      "name": "blog_comment",
      "submit": {
        "method": "POST",
        "url": "https://target.example/comments",
        "body": {"post_id": "1", "content": "{payload}"}
      },
      "confirm_status": [200, 201, 302],
      "view_url": "https://target.example/posts/1",
      "view_param": null,
      "sessions": ["anonymous", "user_a"]
    }

The `{payload}` placeholder in the submit body is replaced with the
actual XSS payload for each test attempt.

Multi-user support: when `sessions` lists more than one session, the
workflow submits as the first session and views as each subsequent session
(simulating "admin views a comment submitted by a regular user").
"""
from __future__ import annotations

import uuid
import logging
from dataclasses import dataclass, field
from typing import Optional

logger = logging.getLogger(__name__)


@dataclass
class StoredWorkflowConfig:
    name: str

    # Submit step
    submit_method: str = "POST"
    submit_url: str = ""
    submit_body: dict = field(default_factory=dict)        # {field: value}, use {payload} placeholder
    submit_headers: dict = field(default_factory=dict)
    submit_content_type: str = "application/x-www-form-urlencoded"
    confirm_statuses: list[int] = field(default_factory=lambda: [200, 201, 302, 303])

    # View step
    view_url: str = ""
    view_method: str = "GET"
    view_headers: dict = field(default_factory=dict)

    # Session profiles (list of session names in test order)
    # First = submitter, rest = viewers
    sessions: list[str] = field(default_factory=lambda: ["default"])

    # How long to wait between submit and view (seconds)
    wait_seconds: float = 0.5


@dataclass
class StoredWorkflowResult:
    workflow_name: str
    scan_id: str
    marker: str
    payload_used: Optional[str] = None
    submitted: bool = False
    submission_status: Optional[int] = None
    marker_found_in_view: bool = False
    marker_context: Optional[str] = None
    browser_executed: bool = False
    screenshot_path: Optional[str] = None
    submit_session: str = "default"
    view_session: str = "default"
    error: Optional[str] = None
    evidence: dict = field(default_factory=dict)

    @property
    def confirmed(self) -> bool:
        return self.browser_executed

    @property
    def potential(self) -> bool:
        return self.marker_found_in_view and not self.browser_executed


class StoredXSSWorkflow:
    """Executes a configurable stored XSS test workflow."""

    def __init__(self, config: StoredWorkflowConfig,
                 session_cookies: dict[str, dict] | None = None,
                 session_headers: dict[str, dict] | None = None):
        self.config = config
        # session_cookies: {"session_name": {"cookie_name": "value", ...}}
        self.session_cookies = session_cookies or {}
        self.session_headers = session_headers or {}

    def _build_body(self, payload: str) -> dict:
        """Replace {payload} placeholder in the submit body."""
        return {
            k: v.replace("{payload}", payload) if isinstance(v, str) else v
            for k, v in self.config.submit_body.items()
        }

    def _session_cookies(self, session: str) -> dict:
        return self.session_cookies.get(session, {})

    def _session_headers(self, session: str) -> dict:
        h = dict(self.config.submit_headers)
        h.update(self.session_headers.get(session, {}))
        return h

    async def run(self, http, payload: str, scan_id: str,
                  browser_config=None, screenshot_dir: str = "screenshots") -> StoredWorkflowResult:
        """Execute the full submit → view → confirm workflow."""
        import asyncio

        cfg = self.config
        marker = f"xssstored{uuid.uuid4().hex[:8]}"
        # Embed the marker inside the payload so we can find it specifically
        marked_payload = payload.replace("alert(1)", f"alert('{marker}')")
        if marker not in marked_payload:
            marked_payload = f"{payload}<!--{marker}-->"

        submit_session = cfg.sessions[0] if cfg.sessions else "default"
        view_sessions = cfg.sessions[1:] if len(cfg.sessions) > 1 else [submit_session]

        result = StoredWorkflowResult(
            workflow_name=cfg.name, scan_id=scan_id,
            marker=marker, payload_used=marked_payload,
            submit_session=submit_session,
            view_session=view_sessions[0] if view_sessions else submit_session,
        )

        # ---- Step 1: Submit ------------------------------------------------
        try:
            body = self._build_body(marked_payload)
            headers = self._session_headers(submit_session)
            cookies = self._session_cookies(submit_session)

            if cfg.submit_content_type == "application/json":
                resp = await http.request(cfg.submit_method, cfg.submit_url,
                                          json=body, headers=headers, cookies=cookies)
            else:
                resp = await http.request(cfg.submit_method, cfg.submit_url,
                                          data=body, headers=headers, cookies=cookies)

            result.submitted = resp.status_code in cfg.confirm_statuses
            result.submission_status = resp.status_code
            result.evidence["submit_status"] = resp.status_code
            result.evidence["submit_url"] = cfg.submit_url

            if not result.submitted:
                result.error = f"Submission failed — status {resp.status_code} not in {cfg.confirm_statuses}"
                logger.warning(f"Stored XSS submit failed: {result.error}")
                return result

        except Exception as e:
            result.error = f"Submit request failed: {e}"
            logger.error(f"Stored XSS submit error: {e}")
            return result

        # ---- Step 2: Wait (configurable delay for async storage) -----------
        if cfg.wait_seconds > 0:
            await asyncio.sleep(cfg.wait_seconds)

        # ---- Step 3: View (as each viewer session) -------------------------
        for view_session in view_sessions:
            try:
                view_headers = self._session_headers(view_session)
                view_cookies = self._session_cookies(view_session)
                view_resp = await http.request(cfg.view_method, cfg.view_url,
                                               headers=view_headers, cookies=view_cookies)
                view_body = view_resp.text
                result.evidence["view_status"] = view_resp.status_code
                result.evidence["view_url"] = cfg.view_url
                result.view_session = view_session

                if marker in view_body or marked_payload in view_body:
                    result.marker_found_in_view = True
                    # Detect context using the reflection analyzer helper
                    from ..intelligence.reflection_analyzer import ReflectionAnalyzer
                    ra = ReflectionAnalyzer()
                    result.marker_context = ra._guess_context(view_body, marker)
                    result.evidence["view_context"] = result.marker_context
                    logger.info(
                        f"Stored XSS marker found in {cfg.view_url} "
                        f"(session={view_session}, context={result.marker_context})"
                    )
                    break

            except Exception as e:
                logger.warning(f"Stored XSS view request failed for session {view_session}: {e}")
                result.evidence[f"view_error_{view_session}"] = str(e)

        if not result.marker_found_in_view:
            return result

        # ---- Step 4: Browser confirmation ----------------------------------
        if browser_config and browser_config.enabled:
            try:
                result.browser_executed, result.screenshot_path = await self._browser_confirm(
                    cfg.view_url, marker, browser_config, screenshot_dir,
                    cookies=self._session_cookies(view_sessions[0] if view_sessions else submit_session)
                )
                result.evidence["browser_execution"] = result.browser_executed
            except Exception as e:
                logger.warning(f"Stored XSS browser confirmation failed: {e}")

        return result

    async def _browser_confirm(self, url: str, marker: str, browser_config,
                                screenshot_dir: str, cookies: dict) -> tuple[bool, str | None]:
        from playwright.async_api import async_playwright
        from pathlib import Path

        async with async_playwright() as p:
            browser_type = getattr(p, browser_config.browser)
            browser = await browser_type.launch(headless=browser_config.headless)
            try:
                context = await browser.new_context()
                if cookies:
                    await context.add_cookies([
                        {"name": k, "value": v, "url": url}
                        for k, v in cookies.items()
                    ])
                page = await context.new_page()
                execution_flag = f"xssflag_{marker}"
                await page.add_init_script(f"""
                    window['{execution_flag}'] = false;
                    const origAlert = window.alert;
                    window.alert = function(v) {{
                        if (String(v).includes('{marker}')) window['{execution_flag}'] = true;
                        return origAlert.apply(this, arguments);
                    }};
                """)
                await page.goto(url, wait_until="networkidle", timeout=12000)
                await page.wait_for_timeout(2000)
                executed = await page.evaluate(f"window['{execution_flag}']")
                ss_path = None
                if executed and browser_config.screenshot_on_confirmation:
                    Path(screenshot_dir).mkdir(parents=True, exist_ok=True)
                    ss_path = str(Path(screenshot_dir) / f"stored_{marker[:8]}.png")
                    try:
                        await page.screenshot(path=ss_path)
                    except Exception:
                        ss_path = None
                await context.close()
                return bool(executed), ss_path
            finally:
                await browser.close()
