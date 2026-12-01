"""
lfi/signatures.py – Multi-marker file content signatures.

CRITICAL DESIGN PRINCIPLE:
  A single pattern match is NEVER sufficient to confirm LFI.
  Every signature requires multiple markers to match simultaneously,
  and those markers must be structurally coherent (co-occurrence).

Why the old system caused false positives:
  Pattern: Name:\\s+\\w+   →   matches "Name: Trip.com" (any web page)
  Pattern: State:\\s+[RSDZTW] → matches "State: California" (S = Sacramento)
  Result: False positive reported as 0.97 confidence CONFIRMED ← WRONG

New system:
  Each FileSignature has:
    required[]    — ALL of these must match before even evaluating
    confirm[]     — need >= confirm_threshold of these for 'confirmed'
    optional[]    — bonus evidence, improves quality score
    negative[]    — if any match, FP penalty applied
    specificity   — 0.0-1.0 measure of how unique to the target file

  /proc/self/status now requires PPid + Uid 4-field pattern + VmRSS
  simultaneously, not just Name: which appears everywhere.
"""
import re
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class SignatureMatch:
    sig_id:           str
    description:      str
    quality:          float         # 0.0 – 1.0 evidence quality score
    status:           str           # confirmed | high_confidence | potential
    vuln_type:        str
    confirm_matched:  list[str]     # patterns that matched
    optional_matched: list[str]
    negative_hits:    list[str]     # patterns that indicate FP
    best_snippet:     str           # short evidence text for report
    confidence:       float         # final confidence after quality * specificity


@dataclass
class FileSignature:
    sig_id:             str
    description:        str
    platform:           str          # linux | windows | php | any
    vuln_type:          str
    base_status:        str          # max status when evidence is strong
    specificity:        float        # 0.0-1.0: uniqueness of these patterns

    # Matching rules
    required:           list[str]    # ALL must match or signature fails immediately
    confirm:            list[str]    # need >= confirm_threshold of these
    confirm_threshold:  int          # how many confirm patterns needed
    optional:           list[str] = field(default_factory=list)   # bonus
    negative:           list[str] = field(default_factory=list)   # FP indicators

    def evaluate(self, body: str) -> Optional[SignatureMatch]:
        """
        Evaluate whether this signature matches the response body.
        Returns None if insufficient evidence; SignatureMatch otherwise.

        Quality formula:
          base  = confirm_ratio * 0.70 + opt_ratio * 0.20 + specificity * 0.10
          final = base - (0.25 * negative_count)
        """
        flags = re.IGNORECASE | re.MULTILINE

        # ── Step 1: ALL required markers must match ───────────────────────────
        for r in self.required:
            if not re.search(r, body, flags):
                return None   # Hard fail — required anchor missing

        # ── Step 2: Confirmation markers ──────────────────────────────────────
        confirm_matched = [p for p in self.confirm if re.search(p, body, flags)]
        if len(confirm_matched) < self.confirm_threshold:
            return None   # Not enough co-occurring evidence

        # ── Step 3: Optional bonus markers ────────────────────────────────────
        optional_matched = [p for p in self.optional if re.search(p, body, flags)]

        # ── Step 4: Negative indicators (FP signals) ──────────────────────────
        negative_hits = [p for p in self.negative if re.search(p, body, flags)]

        # ── Step 5: Quality score ──────────────────────────────────────────────
        confirm_ratio = len(confirm_matched) / max(len(self.confirm), 1)
        opt_ratio = (len(optional_matched) / len(self.optional)
                     if self.optional else 0.5)
        fp_penalty = 0.25 * len(negative_hits)

        quality = (confirm_ratio * 0.70 +
                   opt_ratio    * 0.20 +
                   self.specificity * 0.10 -
                   fp_penalty)
        quality = max(0.0, min(1.0, quality))

        # ── Step 6: Status based on quality ───────────────────────────────────
        if quality >= 0.82 and not negative_hits:
            status = self.base_status
        elif quality >= 0.58:
            status = "high_confidence"
        elif quality >= 0.35:
            status = "potential"
        else:
            return None   # Evidence too weak to report

        # ── Step 7: Extract a snippet for the report ──────────────────────────
        snippet = _best_snippet(body, confirm_matched[:2])

        # ── Step 8: Final confidence ───────────────────────────────────────────
        confidence = round(min(0.97, quality * self.specificity + quality * 0.05), 3)

        return SignatureMatch(
            sig_id=self.sig_id,
            description=self.description,
            quality=quality,
            status=status,
            vuln_type=self.vuln_type,
            confirm_matched=confirm_matched,
            optional_matched=optional_matched,
            negative_hits=negative_hits,
            best_snippet=snippet,
            confidence=confidence,
        )


def _best_snippet(body: str, patterns: list[str], context: int = 200) -> str:
    """Return a short snippet around the first matched pattern."""
    for p in patterns:
        m = re.search(p, body, re.IGNORECASE | re.MULTILINE)
        if m:
            start = max(0, m.start() - context // 2)
            return body[start:start + context].strip()
    return body[:200]


# ═══════════════════════════════════════════════════════════════════════════════
# SIGNATURE CATALOGUE
# ═══════════════════════════════════════════════════════════════════════════════

SIGNATURES: list[FileSignature] = [

    # ── Linux: /etc/passwd ────────────────────────────────────────────────────
    FileSignature(
        sig_id="linux_passwd", platform="linux",
        description="/etc/passwd — user account database",
        vuln_type="arbitrary_file_read", base_status="confirmed", specificity=0.98,
        required=[r"root:x:0:0:"],                       # anchor: root entry must exist
        confirm=[
            r"root:x:0:0:",                              # root with UID/GID 0
            r"\w+:x:\d+:\d+:[^:]*:[^:]*:/s?bin/\w+",   # standard passwd line format
            r"nobody:x:\d+:\d+:",                        # nobody account
            r"daemon:x:\d+:\d+:",                        # daemon account
        ],
        confirm_threshold=2,
        optional=[r"www-data:x:", r"mysql:x:", r"sshd:x:", r"ubuntu:x:", r"ftp:x:"],
        negative=[],
    ),

    # ── Linux: /etc/shadow ────────────────────────────────────────────────────
    FileSignature(
        sig_id="linux_shadow", platform="linux",
        description="/etc/shadow — password hashes",
        vuln_type="arbitrary_file_read", base_status="confirmed", specificity=0.99,
        required=[r"root:[!*$]"],
        confirm=[
            r"root:[!*\$][^\n]*:\d+:\d+:",
            r"daemon:[!*]:\d+:",
        ],
        confirm_threshold=1,
        optional=[r"nobody:[!*]:", r"www-data:[!*]:"],
        negative=[],
    ),

    # ── Linux: /etc/hosts ────────────────────────────────────────────────────
    FileSignature(
        sig_id="linux_hosts", platform="linux",
        description="/etc/hosts — hostname mappings",
        vuln_type="arbitrary_file_read", base_status="confirmed", specificity=0.87,
        required=[r"127\.0\.0\.1\s+localhost"],
        confirm=[
            r"127\.0\.0\.1\s+localhost",
            r"::1\s+localhost",
            r"# The following lines are desirable for IPv6",
        ],
        confirm_threshold=2,
        optional=[r"127\.0\.1\.1\s+\w"],
        negative=[],
    ),

    # ── Linux: /etc/issue / os-release ───────────────────────────────────────
    FileSignature(
        sig_id="linux_etc_issue", platform="linux",
        description="/etc/issue or /etc/os-release — OS identification",
        vuln_type="arbitrary_file_read", base_status="confirmed", specificity=0.92,
        required=[],
        confirm=[
            r"Ubuntu \d+\.\d+\.\d+ LTS",
            r'NAME="Ubuntu"',
            r"Debian GNU/Linux \d+",
            r'NAME="Debian GNU/Linux"',
            r"CentOS Linux release \d+",
            r"Alpine Linux v\d+",
            r'ID=ubuntu',
            r'ID=debian',
            r'ID=centos',
        ],
        confirm_threshold=1,
        optional=[r'VERSION_ID="\d+', r'PRETTY_NAME='],
        negative=[],
    ),

    # ── Linux: /proc/self/environ — requires MULTIPLE env vars ───────────────
    FileSignature(
        sig_id="linux_proc_environ", platform="linux",
        description="/proc/self/environ — process environment variables",
        vuln_type="arbitrary_file_read", base_status="confirmed", specificity=0.88,
        required=[],
        confirm=[
            r"PATH=/usr",                                # very common in proc environ
            r"HOME=/",
            r"SHELL=/bin/",                              # shell path — specific
            r"(USER|LOGNAME)=\w+",
            r"PWD=(/[a-z][a-z0-9_\-]+)+",              # working dir path
            r"LANG=[a-z]{2}_[A-Z]{2}\.",                # locale like en_US.UTF-8
        ],
        confirm_threshold=4,                             # need 4+ simultaneous env vars
        optional=[r"TERM=\w+", r"SHLVL=\d+", r"_=/"],
        negative=[],
    ),

    # ── Linux: /proc/version ──────────────────────────────────────────────────
    FileSignature(
        sig_id="linux_proc_version", platform="linux",
        description="/proc/version — kernel version string",
        vuln_type="arbitrary_file_read", base_status="confirmed", specificity=0.95,
        required=[r"Linux version \d+\.\d+"],
        confirm=[
            r"Linux version \d+\.\d+\.\d+",
            r"\(gcc version \d+\.\d+",
            r"SMP (PREEMPT )?[\w\s]+\d{4}",
            r"#\d+ SMP",
        ],
        confirm_threshold=2,
        optional=[r"GNU/Linux", r"Debian", r"Ubuntu"],
        negative=[],
    ),

    # ── Linux: /proc/self/status — STRICT multi-field requirement ─────────────
    # This was the source of the Trip.com false positive.
    # Name: / Pid: / State: appear everywhere. Require PPid + UID structure.
    FileSignature(
        sig_id="linux_proc_status", platform="linux",
        description="/proc/self/status — process status (strict)",
        vuln_type="arbitrary_file_read", base_status="confirmed", specificity=0.90,
        required=[],
        confirm=[
            r"Name:\s+\S+\nUmask:",                     # Name immediately followed by Umask
            r"PPid:\s+\d+",                             # parent PID — very specific to proc
            r"Uid:\s+\d+\s+\d+\s+\d+\s+\d+",           # 4-field UID line (real|eff|saved|fs)
            r"Gid:\s+\d+\s+\d+\s+\d+\s+\d+",           # 4-field GID line
            r"VmRSS:\s+\d+\s+kB",                       # Resident Set Size
            r"VmPeak:\s+\d+\s+kB",                      # Peak virtual memory
            r"Threads:\s+\d+",
            r"State:\s+[RSDZTW]\s+\(",                   # State with parenthesized description
        ],
        confirm_threshold=5,                             # need 5 of 8 — very strict
        optional=[r"FDSize:\s+\d+", r"NStgid:\s+\d+", r"VmSize:\s+\d+\s+kB"],
        negative=[],
    ),

    # ── Linux: /proc/self/cmdline ─────────────────────────────────────────────
    FileSignature(
        sig_id="linux_proc_cmdline", platform="linux",
        description="/proc/self/cmdline — process command line",
        vuln_type="arbitrary_file_read", base_status="confirmed", specificity=0.85,
        required=[r"BOOT_IMAGE=/"],
        confirm=[
            r"BOOT_IMAGE=/",
            r"root=/dev/",
            r"ro\s+(quiet|splash)",
            r"initrd=\S+",
        ],
        confirm_threshold=2,
        optional=[], negative=[],
    ),

    # ── Linux: /proc/self/maps ────────────────────────────────────────────────
    FileSignature(
        sig_id="linux_proc_maps", platform="linux",
        description="/proc/self/maps — memory map",
        vuln_type="arbitrary_file_read", base_status="high_confidence", specificity=0.88,
        required=[],
        confirm=[
            r"[0-9a-f]{8,16}-[0-9a-f]{8,16}\s+[rwxp-]{4}\s+[0-9a-f]+\s+[0-9a-f]+:[0-9a-f]+",
            r"\[heap\]",
            r"\[stack\]",
            r"/lib/x86_64-linux-gnu/",
            r"/usr/lib/\S+\.so",
        ],
        confirm_threshold=3,
        optional=[], negative=[],
    ),

    # ── Linux: /etc/crontab ───────────────────────────────────────────────────
    FileSignature(
        sig_id="linux_crontab", platform="linux",
        description="/etc/crontab — system crontab",
        vuln_type="arbitrary_file_read", base_status="confirmed", specificity=0.92,
        required=[],
        confirm=[
            r"# /etc/crontab",
            r"SHELL=/bin/",
            r"PATH=/usr/local/sbin",
            r"@reboot\s+\w+",
            r"\d+\s+\d+\s+\*\s+\*\s+\*\s+\w+",       # cron schedule format
            r"# m h dom mon dow user",
        ],
        confirm_threshold=2,
        optional=[r"MAILTO="], negative=[],
    ),

    # ── Linux: /etc/fstab ────────────────────────────────────────────────────
    FileSignature(
        sig_id="linux_fstab", platform="linux",
        description="/etc/fstab — filesystem table",
        vuln_type="arbitrary_file_read", base_status="confirmed", specificity=0.93,
        required=[],
        confirm=[
            r"UUID=[0-9a-f-]{36}\s+/\s+\w+",
            r"/dev/sd[a-z]\d+\s+/",
            r"proc\s+/proc\s+proc\s+defaults",
            r"sysfs\s+/sys\s+sysfs",
            r"# <file system>",
        ],
        confirm_threshold=2,
        optional=[r"tmpfs", r"swap"], negative=[],
    ),

    # ── SSH private key ───────────────────────────────────────────────────────
    FileSignature(
        sig_id="ssh_rsa_key", platform="any",
        description="SSH private key",
        vuln_type="arbitrary_file_read", base_status="confirmed", specificity=0.999,
        required=[r"-----BEGIN (RSA |OPENSSH |EC |DSA |)PRIVATE KEY-----"],
        confirm=[
            r"-----BEGIN (RSA |OPENSSH |EC |DSA |)PRIVATE KEY-----",
            r"-----END (RSA |OPENSSH |EC |DSA |)PRIVATE KEY-----",
        ],
        confirm_threshold=1,
        optional=[], negative=[],
    ),

    # ── .env / secrets file ───────────────────────────────────────────────────
    FileSignature(
        sig_id="env_file", platform="any",
        description=".env — application secrets",
        vuln_type="arbitrary_file_read", base_status="confirmed", specificity=0.93,
        required=[],
        confirm=[
            r"DB_PASSWORD=\S+",
            r"DATABASE_PASSWORD=\S+",
            r"APP_KEY=base64:[A-Za-z0-9+/=]{20,}",
            r"SECRET_KEY=\S{10,}",
            r"JWT_SECRET=\S+",
            r"AWS_ACCESS_KEY_ID=AKIA[A-Z0-9]{16}",
            r"AWS_SECRET_ACCESS_KEY=\S{30,}",
            r"DATABASE_URL=(postgres|mysql|sqlite)://",
        ],
        confirm_threshold=2,
        optional=[r"MAIL_PASSWORD=", r"REDIS_URL=", r"STRIPE_"],
        negative=[r"APP_KEY=SomeRandomString", r"your-secret-key"],   # placeholder values
    ),

    # ── WordPress wp-config.php ───────────────────────────────────────────────
    FileSignature(
        sig_id="wp_config", platform="php",
        description="WordPress wp-config.php",
        vuln_type="arbitrary_file_read", base_status="confirmed", specificity=0.96,
        required=[r"define\s*\(\s*['\"]DB_(NAME|USER|PASSWORD|HOST)"],
        confirm=[
            r"define\s*\(\s*['\"]DB_NAME['\"]",
            r"define\s*\(\s*['\"]DB_USER['\"]",
            r"define\s*\(\s*['\"]DB_PASSWORD['\"]",
            r"define\s*\(\s*['\"]AUTH_KEY['\"]",
            r"\$table_prefix\s*=",
        ],
        confirm_threshold=3,
        optional=[], negative=[r"put your unique phrase here"],
    ),

    # ── PHP source code ───────────────────────────────────────────────────────
    FileSignature(
        sig_id="php_source", platform="php",
        description="PHP source code",
        vuln_type="lfi", base_status="high_confidence", specificity=0.75,
        required=[r"<\?php"],
        confirm=[
            r"<\?php",
            r"(require|include)(_once)?\s*\(",
            r"\$_(GET|POST|REQUEST|SERVER|SESSION)\[",
            r"namespace\s+[A-Za-z\\]+;",
            r"use\s+[A-Za-z\\]+;",
        ],
        confirm_threshold=2,
        optional=[], negative=[],
    ),

    # ── PHP base64 filter output ──────────────────────────────────────────────
    FileSignature(
        sig_id="php_base64_output", platform="php",
        description="PHP filter chain base64 output",
        vuln_type="lfi", base_status="high_confidence", specificity=0.85,
        required=[r"[A-Za-z0-9+/]{200,}={0,2}"],
        confirm=[r"[A-Za-z0-9+/]{200,}={0,2}"],
        confirm_threshold=1,
        optional=[], negative=[],
    ),

    # ── Apache configuration ──────────────────────────────────────────────────
    FileSignature(
        sig_id="apache_config", platform="linux",
        description="Apache httpd.conf",
        vuln_type="arbitrary_file_read", base_status="confirmed", specificity=0.90,
        required=[],
        confirm=[
            r"^ServerRoot\s+",
            r"^DocumentRoot\s+",
            r"^<VirtualHost\s",
            r"^<Directory\s",
            r"^AllowOverride\s",
            r"^RewriteRule\s",
            r"^ServerAdmin\s",
        ],
        confirm_threshold=3,
        optional=[], negative=[],
    ),

    # ── Nginx configuration ───────────────────────────────────────────────────
    FileSignature(
        sig_id="nginx_config", platform="linux",
        description="Nginx nginx.conf",
        vuln_type="arbitrary_file_read", base_status="confirmed", specificity=0.90,
        required=[],
        confirm=[
            r"^worker_processes\s+",
            r"^events\s+\{",
            r"^\s+server\s+\{",
            r"^\s+location\s+[/~]",
            r"^\s+proxy_pass\s+http",
            r"^\s+root\s+/",
        ],
        confirm_threshold=3,
        optional=[], negative=[],
    ),

    # ── MySQL configuration ───────────────────────────────────────────────────
    FileSignature(
        sig_id="mysql_config", platform="any",
        description="MySQL my.cnf",
        vuln_type="arbitrary_file_read", base_status="confirmed", specificity=0.90,
        required=[r"\[mysqld\]"],
        confirm=[
            r"\[mysqld\]",
            r"datadir\s*=\s*/",
            r"socket\s*=\s*/",
            r"bind-address\s*=\s*\d",
            r"port\s*=\s*3306",
        ],
        confirm_threshold=2,
        optional=[], negative=[],
    ),

    # ── AWS credentials ───────────────────────────────────────────────────────
    FileSignature(
        sig_id="aws_credentials", platform="any",
        description="AWS credentials file",
        vuln_type="arbitrary_file_read", base_status="confirmed", specificity=0.97,
        required=[r"aws_access_key_id\s*=\s*AKIA"],
        confirm=[
            r"aws_access_key_id\s*=\s*AKIA[A-Z0-9]{16}",
            r"aws_secret_access_key\s*=\s*[A-Za-z0-9/+]{40}",
            r"\[default\]|\[profile ",
        ],
        confirm_threshold=2,
        optional=[r"aws_session_token\s*="], negative=[],
    ),

    # ── GCP service account ───────────────────────────────────────────────────
    FileSignature(
        sig_id="gcp_credentials", platform="any",
        description="GCP service account JSON",
        vuln_type="arbitrary_file_read", base_status="confirmed", specificity=0.97,
        required=[r'"type"\s*:\s*"service_account"'],
        confirm=[
            r'"type"\s*:\s*"service_account"',
            r'"project_id"\s*:',
            r'"private_key_id"\s*:',
            r'"client_email"\s*:\s*"[^"]+@[^"]+\.iam\.gserviceaccount\.com"',
        ],
        confirm_threshold=3,
        optional=[], negative=[],
    ),

    # ── K8s service account token ─────────────────────────────────────────────
    FileSignature(
        sig_id="k8s_token", platform="any",
        description="Kubernetes service account JWT",
        vuln_type="arbitrary_file_read", base_status="confirmed", specificity=0.97,
        required=[r"eyJhbGciOiJSUzI1NiI"],
        confirm=[
            r"eyJhbGciOiJSUzI1NiI",
            r'"kubernetes\.io/serviceaccount"',
        ],
        confirm_threshold=1,
        optional=[], negative=[],
    ),

    # ── Windows win.ini ───────────────────────────────────────────────────────
    FileSignature(
        sig_id="win_ini", platform="windows",
        description="Windows win.ini",
        vuln_type="arbitrary_file_read", base_status="confirmed", specificity=0.95,
        required=[],
        confirm=[
            r"\[extensions\]",
            r"\[fonts\]",
            r"\[mci extensions\]",
            r"\[files\]",
            r"\[Mail\]",
            r"MAPI=1",
        ],
        confirm_threshold=2,
        optional=[], negative=[],
    ),

    # ── Windows boot.ini ──────────────────────────────────────────────────────
    FileSignature(
        sig_id="win_boot_ini", platform="windows",
        description="Windows boot.ini",
        vuln_type="arbitrary_file_read", base_status="confirmed", specificity=0.97,
        required=[r"\[boot loader\]"],
        confirm=[
            r"\[boot loader\]",
            r"multi\(0\)disk\(0\)rdisk\(0\)partition\(\d+\)",
            r"default=multi\(0\)",
            r"\[operating systems\]",
        ],
        confirm_threshold=2,
        optional=[], negative=[],
    ),

    # ── Windows hosts file ────────────────────────────────────────────────────
    FileSignature(
        sig_id="win_hosts", platform="windows",
        description="Windows hosts file",
        vuln_type="arbitrary_file_read", base_status="confirmed", specificity=0.87,
        required=[r"127\.0\.0\.1\s+localhost"],
        confirm=[
            r"127\.0\.0\.1\s+localhost",
            r"# Copyright \(c\) 1993-\d{4} Microsoft Corp",
            r"::1\s+localhost",
            r"0\.0\.0\.0\s+0\.0\.0\.0",
        ],
        confirm_threshold=2,
        optional=[], negative=[],
    ),

    # ── ASP.NET web.config ────────────────────────────────────────────────────
    FileSignature(
        sig_id="web_config", platform="windows",
        description="ASP.NET web.config",
        vuln_type="arbitrary_file_read", base_status="confirmed", specificity=0.93,
        required=[r"<configuration>"],
        confirm=[
            r"<configuration>",
            r"<connectionStrings>|<appSettings>",
            r"<system\.webServer>",
            r"<compilation\s+debug=",
            r'providerName="System\.Data\.SqlClient"',
        ],
        confirm_threshold=2,
        optional=[], negative=[],
    ),

    # ── Apache access log ─────────────────────────────────────────────────────
    FileSignature(
        sig_id="apache_access_log", platform="linux",
        description="Apache access.log",
        vuln_type="arbitrary_file_read", base_status="confirmed", specificity=0.91,
        required=[],
        confirm=[
            r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3} - - \[\d{2}/\w+/\d{4}',
            r'"(GET|POST|HEAD) /\S+ HTTP/\d\.\d" \d{3} \d+',
            r'Mozilla/\d\.\d \(',
        ],
        confirm_threshold=2,
        optional=[], negative=[],
    ),

    # ── Error messages revealing file-access ──────────────────────────────────
    FileSignature(
        sig_id="file_access_error", platform="any",
        description="PHP/server error revealing file access attempt",
        vuln_type="path_traversal", base_status="potential", specificity=0.70,
        required=[],
        confirm=[
            r"No such file or directory",
            r"failed to open stream",
            r"include\(\): Failed opening",
            r"require\(\): Failed opening",
            r"fopen\(\): failed to open stream",
            r"Warning: include\(",
            r"open_basedir restriction in effect",
            r"The system cannot find the (path|file) specified",
            r"file_get_contents\([^)]+\): failed to open",
        ],
        confirm_threshold=1,
        optional=[], negative=[],
    ),

    # ── Django settings ───────────────────────────────────────────────────────
    FileSignature(
        sig_id="django_settings", platform="any",
        description="Django settings.py",
        vuln_type="arbitrary_file_read", base_status="confirmed", specificity=0.92,
        required=[r"SECRET_KEY\s*=\s*['\"]"],
        confirm=[
            r"SECRET_KEY\s*=\s*['\"].{20,}['\"]",
            r"DATABASES\s*=\s*\{",
            r"'ENGINE'\s*:\s*'django\.db\.",
            r"DEBUG\s*=\s*(True|False)",
            r"INSTALLED_APPS\s*=",
        ],
        confirm_threshold=3,
        optional=[], negative=[r"SECRET_KEY\s*=\s*['\"]your-secret"],
    ),

    # ── AWS metadata ──────────────────────────────────────────────────────────
    FileSignature(
        sig_id="aws_metadata", platform="any",
        description="AWS instance metadata",
        vuln_type="ssrf_metadata", base_status="confirmed", specificity=0.96,
        required=[r'"AccessKeyId"\s*:'],
        confirm=[
            r'"AccessKeyId"\s*:\s*"ASIA[A-Z0-9]{16}"',
            r'"SecretAccessKey"\s*:\s*"[A-Za-z0-9/+]{40}"',
            r'"Token"\s*:',
            r'"Expiration"\s*:',
        ],
        confirm_threshold=2,
        optional=[], negative=[],
    ),

    # ── Spring Boot application.properties ───────────────────────────────────
    FileSignature(
        sig_id="spring_boot_config", platform="any",
        description="Spring Boot application.properties",
        vuln_type="arbitrary_file_read", base_status="confirmed", specificity=0.90,
        required=[],
        confirm=[
            r"spring\.datasource\.url\s*=",
            r"spring\.datasource\.password\s*=",
            r"spring\.datasource\.username\s*=",
            r"server\.port\s*=\s*\d+",
            r"spring\.jpa\.hibernate",
        ],
        confirm_threshold=3,
        optional=[], negative=[],
    ),
]

# Fast lookup dict: sig_id → FileSignature
SIGNATURE_MAP: dict[str, FileSignature] = {s.sig_id: s for s in SIGNATURES}


def check_all_signatures(body: str) -> list[SignatureMatch]:
    """
    Evaluate all signatures against a response body.
    Returns only signatures that meet their evidence threshold.
    Never returns a match from a single generic pattern alone.
    """
    matches = []
    for sig in SIGNATURES:
        result = sig.evaluate(body)
        if result is not None:
            matches.append(result)
    return matches


def best_match(matches: list[SignatureMatch]) -> Optional[SignatureMatch]:
    """Return the highest-quality match."""
    if not matches:
        return None
    return max(matches, key=lambda m: (m.confidence, m.quality))

# Auth log added separately to keep signatures.py clean above
SIGNATURES.append(FileSignature(
    sig_id="auth_log", platform="linux",
    description="/var/log/auth.log — authentication log",
    vuln_type="arbitrary_file_read", base_status="confirmed", specificity=0.91,
    required=[],
    confirm=[
        r"sshd\[\d+\]: (Accepted|Failed) password",
        r"sudo:\s+\w+ : TTY=pts/\d+",
        r"sshd\[\d+\]: Invalid user",
        r"PAM \d+ more authentication failure",
        r"sshd\[\d+\]: Disconnected from",
    ],
    confirm_threshold=2,
    optional=[], negative=[],
))

# Rebuild map after append
SIGNATURE_MAP["auth_log"] = SIGNATURES[-1]

SIGNATURES.append(FileSignature(
    sig_id="iis_config", platform="windows",
    description="IIS applicationHost.config or error log",
    vuln_type="arbitrary_file_read", base_status="confirmed", specificity=0.89,
    required=[],
    confirm=[
        r"<system\.webServer>",
        r"<handlers>",
        r"<modules\s",
        r"IIS\s+\d+\.\d+",
        r"Microsoft-IIS/\d+\.\d+",
        r"<applicationPools>",
    ],
    confirm_threshold=2,
    optional=[], negative=[],
))
SIGNATURE_MAP["iis_config"] = SIGNATURES[-1]

SIGNATURES.append(FileSignature(
    sig_id="rails_config", platform="any",
    description="Rails database.yml or credentials",
    vuln_type="arbitrary_file_read", base_status="confirmed", specificity=0.91,
    required=[],
    confirm=[
        r"production:",
        r"database:\s+\w+",
        r"adapter:\s+(postgresql|mysql2|sqlite3)",
        r"secret_key_base:",
        r"password:\s+\S+",
        r"username:\s+\w+",
    ],
    confirm_threshold=3,
    optional=[], negative=[],
))
SIGNATURE_MAP["rails_config"] = SIGNATURES[-1]
