"""Framework and Technology Detector.

Detects the server-side framework, JavaScript libraries, and WAF/CDN from
HTTP response signals. Used to refine payload selection and context analysis:

  - Django/Jinja2/Twig → likely auto-escapes HTML; entity-encoding transforms expected
  - Angular/Vue/React → may have DOM sinks via client-side rendering
  - jQuery → $.html(), $.append() etc. are common XSS sinks
  - WordPress → specific plugin-based attack surfaces
  - Spring/ASP.NET → frameworks with CSRF and template behaviour

Detection is heuristic and multi-signal — never trust one signal alone.
Results are stored in evidence and shown in reports; they do NOT automatically
suppress or confirm findings.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field


@dataclass
class TechSignal:
    name: str           # human label, e.g. "React", "Django"
    category: str       # framework | js_library | server | cdn | waf | cms
    confidence: str     # high | medium | low
    signals: list[str]  # which indicators triggered this detection


@dataclass
class TechProfile:
    technologies: list[TechSignal] = field(default_factory=list)

    @property
    def names(self) -> list[str]:
        return [t.name for t in self.technologies]

    @property
    def has_auto_escaping(self) -> bool:
        """True when the detected framework is known to HTML-escape by default."""
        auto_escape = {"Django", "Jinja2", "Twig", "Blade", "Thymeleaf",
                       "Razor", "Handlebars", "Mustache", "ERB", "Ruby on Rails"}
        return bool(auto_escape & set(self.names))

    @property
    def has_dom_sinks(self) -> bool:
        """True when a client-side framework known to use innerHTML/eval sinks is detected."""
        sink_libs = {"jQuery", "Angular", "AngularJS", "Vue.js", "React",
                     "Svelte", "Alpine.js", "Knockout.js"}
        return bool(sink_libs & set(self.names))

    def summary(self) -> str:
        if not self.technologies:
            return "No framework fingerprints detected"
        high = [t.name for t in self.technologies if t.confidence == "high"]
        med = [t.name for t in self.technologies if t.confidence == "medium"]
        parts = []
        if high:
            parts.append(f"Detected: {', '.join(high)}")
        if med:
            parts.append(f"Possible: {', '.join(med)}")
        return "; ".join(parts)


# ---- Detection rules ------------------------------------------------------
# Each rule: (name, category, confidence, [(header_or_body, pattern), ...])
# All patterns in a rule must match for the rule to fire (AND logic).
# Rules are tried in order; a technology can only be detected once.

_HEADER_RULES: list[tuple[str, str, str, list[tuple[str, str]]]] = [
    # Server headers
    ("Django",       "framework", "high",   [("server", r"WSGIServer|gunicorn"), ("x-frame-options", r".")]),
    ("Ruby on Rails","framework", "medium", [("x-powered-by", r"Phusion Passenger|mod_rails"), ("server", r"nginx|Apache")]),
    ("Laravel",      "framework", "high",   [("set-cookie", r"laravel_session")]),
    ("ASP.NET",      "framework", "high",   [("x-powered-by", r"ASP\.NET"), ("x-aspnet-version", r".")]),
    ("ASP.NET Core", "framework", "high",   [("server", r"Kestrel|Microsoft-IIS"), ("x-powered-by", r"ASP\.NET")]),
    ("PHP",          "server",    "high",   [("x-powered-by", r"PHP/")]),
    ("Express.js",   "framework", "high",   [("x-powered-by", r"Express")]),
    ("Nginx",        "server",    "high",   [("server", r"nginx")]),
    ("Apache",       "server",    "high",   [("server", r"Apache")]),
    ("IIS",          "server",    "high",   [("server", r"Microsoft-IIS")]),
    ("Cloudflare",   "cdn",       "high",   [("cf-ray", r".")]),
    ("Akamai",       "cdn",       "high",   [("x-check-cacheable", r"."), ("server", r"AkamaiGHost")]),
    ("Fastly",       "cdn",       "high",   [("x-cache", r"HIT|MISS"), ("x-served-by", r"cache-")]),
    ("WordPress",    "cms",       "high",   [("set-cookie", r"wordpress_")]),
    ("Drupal",       "cms",       "high",   [("x-generator", r"Drupal"), ("set-cookie", r"SESS")]),
]

_BODY_RULES: list[tuple[str, str, str, list[str]]] = [
    # JS framework fingerprints in page source
    ("React",       "js_library", "high",   [r"react\.development\.js|react\.production\.min\.js|__NEXT_DATA__|\"react-root\""]),
    ("Next.js",     "framework",  "high",   [r"__NEXT_DATA__|/_next/static/"]),
    ("Vue.js",      "js_library", "high",   [r"vue\.js|vue\.min\.js|v-bind:|v-on:|v-model="]),
    ("Nuxt.js",     "framework",  "high",   [r"__nuxt|/_nuxt/"]),
    ("Angular",     "js_library", "high",   [r"ng-version=|angular\.min\.js|ng-app=|\\[routerLink\\]"]),
    ("AngularJS",   "js_library", "high",   [r"angular\.js|ng-app=|ng-controller=|\\$scope"]),
    ("jQuery",      "js_library", "high",   [r"jquery\.js|jquery\.min\.js|jquery-\\d"]),
    ("Svelte",      "js_library", "medium", [r"__svelte|svelte-\\d"]),
    ("Alpine.js",   "js_library", "medium", [r"x-data=|x-init=|alpine\.js"]),
    ("Knockout.js", "js_library", "medium", [r"ko\.observable|data-bind="]),
    ("Ember.js",    "js_library", "medium", [r"ember\.js|Ember\.Application"]),
    ("Backbone.js", "js_library", "medium", [r"backbone\.js|Backbone\.View"]),

    # Server-side framework hints in HTML
    ("Django",       "framework",  "medium", [r"csrfmiddlewaretoken|csrftoken", r"django"]),
    ("Rails",        "framework",  "medium", [r"authenticity_token.*rails|data-remote=\"true\""]),
    ("Laravel",      "framework",  "medium", [r"<meta name=\"csrf-token\""]),
    ("WordPress",    "cms",        "high",   [r"wp-content|wp-includes|WordPress"]),
    ("Joomla",       "cms",        "high",   [r"Joomla!|/components/com_"]),
    ("Drupal",       "cms",        "high",   [r"Drupal\.settings|/sites/default/files/"]),
    ("Magento",      "cms",        "high",   [r"Mage\.Cookies|FORM_KEY.*var x"]),
    ("Shopify",      "cms",        "high",   [r"Shopify\.theme|cdn\.shopify\.com"]),

    # Template engines (lower confidence — can appear in bundled assets)
    ("Twig",         "framework",  "low",    [r"{{.*}}|{%.*%}"]),
    ("Handlebars",   "js_library", "low",    [r"Handlebars\.compile|\\{\\{.*\\}\\}"]),
    ("Mustache",     "js_library", "low",    [r"Mustache\.render"]),
]


def detect(headers: dict[str, str], body: str = "") -> TechProfile:
    """Detect technologies from HTTP response headers and body content."""
    profile = TechProfile()
    seen: set[str] = set()

    h_lower = {k.lower(): v for k, v in (headers or {}).items()}

    # Header-based detection
    for name, cat, conf, conditions in _HEADER_RULES:
        if name in seen:
            continue
        matched_signals = []
        all_matched = True
        for hdr, pat in conditions:
            val = h_lower.get(hdr, "")
            if re.search(pat, val, re.I):
                matched_signals.append(f"header {hdr}: matched /{pat}/")
            else:
                all_matched = False
                break
        if all_matched and matched_signals:
            profile.technologies.append(TechSignal(name, cat, conf, matched_signals))
            seen.add(name)

    # Body-based detection (capped to first 100 KB to avoid huge pages)
    body_sample = (body or "")[:100_000]
    for name, cat, conf, patterns in _BODY_RULES:
        if name in seen:
            continue
        matched_signals = []
        # All patterns in the rule must match (AND)
        all_matched = True
        for pat in patterns:
            if re.search(pat, body_sample, re.I):
                matched_signals.append(f"body: matched /{pat[:60]}/")
            else:
                all_matched = False
                break
        if all_matched and matched_signals:
            profile.technologies.append(TechSignal(name, cat, conf, matched_signals))
            seen.add(name)

    return profile
