import os, shutil, uuid, logging
from pathlib import Path
from typing import List
from ..config import BrowserConfig
from ..core.models import TestCase, ParamLocation
from playwright.async_api import async_playwright

logger = logging.getLogger(__name__)


class BrowserValidator:
    """Loads the candidate payload in a real browser and checks whether it
    actually executes.

    v0.2.0 fixes:
      - CRITICAL: `validate()` previously read `test_case.target.parameter`,
        a field that does not exist on the Target model (it has
        `parameters`, plural, a list). Every single call to this method
        raised AttributeError and was silently swallowed by the bare
        `except Exception` in engine.py, so browser validation *always*
        failed and every finding was capped at POTENTIAL_XSS regardless of
        whether the payload truly executed. It now reads
        `test_case.parameter` (the field the pipeline actually populates).
      - Only query-string targets are navigated directly (a GET request is
        the only case a browser can "just visit"); form/json_body targets
        are documented as a known limitation rather than silently mis-handled.
      - Iterates multiple candidate payloads up to `budgets.browser_validation`
        instead of only ever trying one, and takes a screenshot on confirmed
        execution for report evidence.
    """

    def __init__(self, config: BrowserConfig, screenshot_dir: str = "screenshots"):
        self.config = config
        self.screenshot_dir = Path(screenshot_dir)

    async def validate_candidates(self, test_case: TestCase, payloads: List[str], budget: int) -> dict:
        if test_case.location != ParamLocation.QUERY:
            return {"executed": False, "skipped_reason": "browser validation only supports query-string targets"}

        for payload in payloads[: max(1, budget)]:
            result = await self._validate_one(test_case, payload)
            if result.get("executed"):
                result["payload"] = payload
                return result
        return {"executed": False}

    def _build_url(self, url: str, param: str, payload: str) -> str:
        from ..core.url_utils import inject_query_param
        return inject_query_param(url, param, payload)

    async def _validate_one(self, test_case: TestCase, payload: str) -> dict:
        marker = f"__xss_v_{uuid.uuid4().hex[:8]}__"
        try:
            async with async_playwright() as p:
                browser_type = getattr(p, self.config.browser)
                exec_path = self._get_executable_path(self.config.browser)
                launch_opts = {"headless": self.config.headless}
                if exec_path:
                    launch_opts["executable_path"] = exec_path
                browser = await browser_type.launch(**launch_opts)
                try:
                    context = await browser.new_context()
                    page = await context.new_page()

                    await page.add_init_script(f"""
                        window['{marker}'] = false;
                        window.originalAlert = window.alert;
                        window.alert = function() {{ window['{marker}'] = true; originalAlert.apply(this, arguments); }};
                        window.originalConfirm = window.confirm;
                        window.confirm = function() {{ window['{marker}'] = true; return true; }};
                        window.originalPrompt = window.prompt;
                        window.prompt = function() {{ window['{marker}'] = true; return ''; }};
                    """)

                    url = self._build_url(test_case.target.url, test_case.parameter, payload)
                    await page.goto(url, wait_until="networkidle", timeout=10000)
                    await page.wait_for_timeout(1500)

                    executed = await page.evaluate(f"window['{marker}']")
                    screenshot_path = None
                    if executed and self.config.screenshot_on_confirmation:
                        self.screenshot_dir.mkdir(parents=True, exist_ok=True)
                        screenshot_path = str(self.screenshot_dir / f"tc{test_case.id}_{uuid.uuid4().hex[:6]}.png")
                        try:
                            await page.screenshot(path=screenshot_path)
                        except Exception as e:
                            logger.warning(f"Screenshot capture failed: {e}")
                            screenshot_path = None

                    return {"executed": bool(executed), "screenshot_path": screenshot_path}
                finally:
                    await browser.close()
        except Exception as e:
            logger.warning(f"Browser validation error for test case {test_case.id}: {e}")
            return {"executed": False, "error": str(e)}

    def _get_executable_path(self, browser_type: str) -> str | None:
        env_map = {
            "firefox": "PLAYWRIGHT_FIREFOX_EXECUTABLE_PATH",
            "chromium": "PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH",
            "webkit": "PLAYWRIGHT_WEBKIT_EXECUTABLE_PATH",
        }
        env_var = env_map.get(browser_type)
        if env_var and env_var in os.environ:
            path = os.environ[env_var]
            if shutil.which(path) or os.path.isfile(path):
                return path
        common_names = {
            "firefox": ["firefox", "firefox-esr"],
            "chromium": ["chromium", "chromium-browser", "google-chrome", "chrome"],
            "webkit": ["webkitgtk"],
        }
        for name in common_names.get(browser_type, []):
            found = shutil.which(name)
            if found:
                return found
        return None
