#!/usr/bin/env python3
"""
repoguard: pemindai statis repositori sebelum dipasang.

Alat ini mengklone repo (jika URL) dan memeriksa file secara statis.
Tidak menjalankan skrip, build, atau instalasi dari repo.

Contoh:
    python3 repoguard.py https://github.com/owner/repo
    python3 repoguard.py /path/to/repo --json > report.json
"""

from __future__ import annotations

import argparse
import codecs
import fnmatch
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.request
from dataclasses import dataclass, asdict, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote

VERSION = "1.1.0"
TOOL = "repoguard"

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

MAX_READ_BYTES = 2 * 1024 * 1024
DEFAULT_MAX_FILES = 20_000
DEFAULT_MAX_BYTES = 500 * 1024 * 1024

SKIP_DIRS = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".tox",
    ".nox",
}

SCRIPT_EXTS = {
    ".sh",
    ".bash",
    ".zsh",
    ".ksh",
    ".ps1",
    ".psm1",
    ".psd1",
    ".bat",
    ".cmd",
    ".vbs",
}

JS_EXTS = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx"}
PY_EXTS = {".py", ".pyw"}
PHP_EXTS = {".php"}
RB_EXTS = {".rb"}
JAVA_EXTS = {".java", ".kt", ".kts"}
PS_EXTS = {".ps1", ".psm1", ".psd1"}
SHELL_EXTS = {".sh", ".bash", ".zsh", ".ksh"}
SHELL_CONTEXT_EXTS = SHELL_EXTS | {".yml", ".yaml"}

BINARY_EXTS_HIGH = {
    ".exe",
    ".dll",
    ".so",
    ".dylib",
    ".bin",
    ".pyd",
    ".node",
    ".msi",
    ".deb",
    ".rpm",
    ".apk",
    ".ipa",
    ".jar",
    ".class",
}

BINARY_EXTS_MEDIUM = {".wasm", ".elf", ".o", ".a", ".lib", ".sys", ".vxd"}

SOURCE_EXTS = {
    ".py",
    ".pyw",
    ".js",
    ".mjs",
    ".cjs",
    ".jsx",
    ".ts",
    ".tsx",
    ".sh",
    ".bash",
    ".zsh",
    ".ps1",
    ".psm1",
    ".bat",
    ".cmd",
    ".php",
    ".rb",
    ".java",
    ".kt",
    ".go",
    ".rs",
    ".c",
    ".h",
    ".cpp",
    ".cs",
    ".swift",
    ".pl",
    ".lua",
    ".r",
    ".scala",
    ".ex",
    ".exs",
    ".erl",
    ".hrl",
    ".clj",
    ".hs",
    ".ml",
    ".fs",
    ".vb",
    ".asm",
    ".ipynb",
    ".html",
    ".htm",
}

BINARY_MAGICS = (
    (b"\x7fELF", "ELF"),
    (b"MZ", "PE/Windows"),
    (b"\xca\xfe\xba\xbe", "Java class / Mach-O fat"),
    (b"\xfe\xed\xfa\xce", "Mach-O"),
    (b"\xfe\xed\xfa\xcf", "Mach-O 64"),
    (b"\xce\xfa\xed\xfe", "Mach-O 32"),
    (b"\xcf\xfa\xed\xfe", "Mach-O 64"),
)


@dataclass(frozen=True)
class Rule:
    id: str
    severity: str
    category: str
    message: str
    pattern: str
    scope: tuple[str, ...] | None = None
    redact: bool = False


@dataclass
class Finding:
    rule_id: str
    severity: str
    category: str
    message: str
    file: str | None = None
    line: int | None = None
    snippet: str | None = None


# Catatan: tidak ada flag (?i) di dalam pattern; regex gabungan memakai
# re.IGNORECASE agar aman ketika digabung menjadi satu alternasi besar.
LINE_RULES = [
    Rule(
        "REMOTE_PIPE_SH",
        "HIGH",
        "exec-remot",
        "Mengunduh kode dari internet lalu menjalankannya langsung di shell",
        r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|k|fi)?sh\b",
    ),
    Rule(
        "B64_DECODE_PIPE_SH",
        "HIGH",
        "exec-remot",
        "Meng-decode base64 lalu mengeksekusinya di shell",
        r"\bbase64\s+(?:-d|--decode)\b[^\n]*\|\s*(?:ba)?sh\b",
    ),
    Rule(
        "SH_EVAL_B64",
        "HIGH",
        "exec-remot",
        "Evaluasi output decode/base64 di shell (polanya mirip payload terenkrip)",
        r"\beval\s+\$\([^)]*(?:base64|xxd|openssl\s+base64)",
    ),
    Rule(
        "SH_DEV_TCP",
        "HIGH",
        "exec-remot",
        "Pemakaian /dev/tcp, sering dipakai untuk reverse shell",
        r"/dev/tcp/",
    ),
    Rule(
        "REVERSE_SHELL",
        "HIGH",
        "exec-remot",
        "Polanya mirip reverse shell (nc/socat dengan -e atau /dev/tcp)",
        r"\b(?:nc|ncat|socat)\b[^\n]*(?:-e\s*/bin/(?:ba)?sh|/dev/tcp/)",
    ),
    Rule(
        "PS_IEX",
        "HIGH",
        "exec-remot",
        "Invoke-Expression/iex menjalankan string sebagai kode PowerShell",
        r"\b(?:Invoke-Expression\b|\biex\b)",
    ),
    Rule(
        "PS_ENCODED",
        "HIGH",
        "exec-remot",
        "PowerShell -EncodedCommand (command terenkrip base64)",
        r"-EncodedCommand\b",
    ),
    Rule(
        "PS_DOWNLOAD",
        "MEDIUM",
        "exec-remot",
        "Fungsi unduh PowerShell; periksa tujuan dan eksekusinya",
        r"\b(?:Invoke-WebRequest|DownloadString|DownloadFile|Net\.WebClient)\b",
    ),
    Rule(
        "PS_HIDDEN",
        "MEDIUM",
        "exec-remot",
        "PowerShell dijalankan dengan jendela tersembunyi",
        r"powershell(?:\.exe)?\b[^\n]*(?:-w\s+h|-windowstyle\s+hidden)",
    ),
    Rule(
        "CERTUTIL_DOWNLOAD",
        "HIGH",
        "exec-remot",
        "certutil memunduh/meng-decode file (bisa dipakai untuk menarik payload)",
        r"\bcertutil\b[^\n]*(?:-urlcache|-decode)\b",
    ),
    Rule(
        "BITSADMIN_DOWNLOAD",
        "HIGH",
        "exec-remot",
        "bitsadmin /transfer mengunduh file dari server",
        r"\bbitsadmin\b[^\n]*/transfer\b",
    ),
    Rule(
        "MSHTA_URL",
        "HIGH",
        "exec-remot",
        "mshta memuat skrip/URL remote",
        r"\bmshta\b[^\n]*https?://",
    ),
    Rule(
        "REGSVR32_URL",
        "HIGH",
        "exec-remot",
        "regsvr32 memuat DLL dari URL (pola Squiblydoo)",
        r"\bregsvr32\b[^\n]*/i:https?://",
    ),
    Rule(
        "JS_CHILD_PROCESS",
        "MEDIUM",
        "exec-remot",
        "Memakai child_process; periksa apakah ada perintah eksternal",
        r"(?:from\s+['\"](?:child_process)['\"]|require\(\s*['\"]child_process['\"]\s*\))",
    ),
    Rule(
        "JS_PROCESS_BINDING",
        "MEDIUM",
        "exec-remot",
        "process.binding membangun akses level rendah ke API Node",
        r"\bprocess\.binding\b",
    ),
    Rule(
        "JS_EVAL_B64",
        "HIGH",
        "exec-remot",
        "eval/new Function pada hasil atob/decodeURIComponent/Buffer base64",
        r"\b(?:eval|new\s+Function)\s*\(\s*(?:atob|decodeURIComponent|Buffer\.from\s*\([^\n]*base64)",
    ),
    Rule(
        "PY_OS_SYSTEM",
        "MEDIUM",
        "exec-remot",
        "os.system menjalankan perintah shell",
        r"\bos\.system\s*\(",
    ),
    Rule(
        "PY_OS_POPEN",
        "MEDIUM",
        "exec-remot",
        "os.popen menjalankan perintah shell",
        r"\bos\.popen\s*\(",
    ),
    Rule(
        "PY_SUBPROCESS_SHELL",
        "MEDIUM",
        "exec-remot",
        "subprocess dengan shell=True (risiko command injection)",
        r"subprocess\.\w+\([^\n]*shell\s*=\s*True",
    ),
    Rule(
        "PY_EXEC_ENCODED",
        "HIGH",
        "exec-remot",
        "exec/eval pada hasil decode/base64/hex/zlib (payload terenkrip)",
        r"\b(?:exec|eval)\s*\(\s*(?:compile\s*\()?\s*(?:base64\.b64decode|bytes\.fromhex|zlib\.decompress|codecs\.decode)",
    ),
    Rule(
        "PY_PICKLE",
        "LOW",
        "exec-remot",
        "pickle.loads dapat mengeksekusi kode dari data yang tidak tepercaya",
        r"\bpickle\.loads?\s*\(",
    ),
    Rule(
        "PERSIST_RC",
        "HIGH",
        "persistensi",
        "Menulis ke file shell config (potensi persistensi)",
        r"(?:>>?\s*|tee\s+)[^\n]*(?:\.(?:bashrc|bash_profile|zshrc|profile))\b",
    ),
    Rule(
        "CRON_WRITE",
        "MEDIUM",
        "persistensi",
        "Pemakaian crontab (periksa apakah itu jadwal legit)",
        r"\bcrontab\b",
    ),
    Rule(
        "SSH_KEYS_WRITE",
        "MEDIUM",
        "persistensi",
        "Menulis ke authorized_keys (potensi akses SSH permanen)",
        r"(?:>>?\s*|tee\s+)[^\n]*authorized_keys",
    ),
    Rule(
        "DISCORD_WEBHOOK",
        "HIGH",
        "exfil",
        "Discord webhook (sering dipakai untuk exfiltrasi data)",
        r"https://(?:canary\.)?discord(?:app)?\.com/api/webhooks/",
    ),
    Rule(
        "TELEGRAM_BOT",
        "HIGH",
        "exfil",
        "Telegram bot API dengan token (sering dipakai untuk exfiltrasi)",
        r"https://api\.telegram\.org/bot\d+:[\w-]{30,}",
    ),
    Rule(
        "RAW_IP_URL",
        "MEDIUM",
        "jaringan",
        "URL langsung ke IP (periksa kepatutannya)",
        r"https?://(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?:[/?#]|$)",
    ),
    Rule(
        "SHARED_HOSTING",
        "MEDIUM",
        "jaringan",
        "Layanan paste/transfer/file berbagi atau .onion (periksa kepatutannya)",
        r"pastebin\.com|transfer\.sh|0x0\.st|ngrok(?:\.io|\.free)?|\.onion\b",
    ),
    Rule(
        "PRIVATE_KEY",
        "HIGH",
        "sekret",
        "Kunci privat terdeteksi di repo (bahaya keamanan, bukan malware)",
        r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----",
        redact=True,
    ),
    Rule(
        "AWS_ACCESS_KEY",
        "HIGH",
        "sekret",
        "Access key AWS terdeteksi (bahaya keamanan)",
        r"\bAKIA[0-9A-Z]{16}\b",
        redact=True,
    ),
    Rule(
        "GITHUB_TOKEN",
        "HIGH",
        "sekret",
        "Token GitHub terdeteksi (bahaya keamanan)",
        r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{80,}\b",
        redact=True,
    ),
    Rule(
        "SLACK_TOKEN",
        "HIGH",
        "sekret",
        "Token Slack terdeteksi (bahaya keamanan)",
        r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b",
        redact=True,
    ),
    Rule(
        "PHP_EVAL_ENCODED",
        "HIGH",
        "exec-remot",
        "eval PHP pada hasil base64/gzip/rot13 (payload terenkrip)",
        r"\beval\s*\(\s*(?:base64_decode|gzinflate|str_rot13)\s*\(",
    ),
    Rule(
        "PHP_SYSTEM",
        "MEDIUM",
        "exec-remot",
        "Fungsi eksekusi shell PHP",
        r"\b(?:system|exec|shell_exec|passthru)\s*\(",
    ),
    Rule(
        "RUBY_SYSTEM",
        "MEDIUM",
        "exec-remot",
        "Pemakaian system/exec di Ruby",
        r"\b(?:system|exec)\s*\(",
    ),
    Rule(
        "JAVA_EXEC",
        "MEDIUM",
        "exec-remot",
        "Runtime.exec di Java",
        r"Runtime\.getRuntime\s*\(\s*\)\s*\.exec\s*\(",
    ),
    Rule(
        "GH_PR_TARGET",
        "MEDIUM",
        "ci",
        "Workflow pull_request_target; periksa apakah kode PR dijalankan dengan token CI",
        r"pull_request_target",
    ),
]

COMBINED_LINE_RE = re.compile(
    "|".join(f"(?P<RULE_{i}>{rule.pattern})" for i, rule in enumerate(LINE_RULES)),
    re.IGNORECASE,
)

B64_BLOB_RE = re.compile(r"[A-Za-z0-9+/]{400,}={0,2}")
HEX_BLOB_RE = re.compile(r"\b[0-9a-fA-F]{1024,}\b")
EXEC_KW_RE = re.compile(
    r"\b(?:eval|exec|child_process|os\.system|subprocess|Invoke-Expression|atob|fromBase64String|popen|system)\b",
    re.IGNORECASE,
)
BLOB_CODE_RE = re.compile(
    r"\b(?:eval|exec|execfile|compile|atob|b64decode|b64encode|fromBase64String|"
    r"decodeURIComponent|Buffer\.from|zlib|marshal|pickle|child_process|os\.system|subprocess|spawn|execSync)\b",
    re.IGNORECASE,
)
SECRET_RE = re.compile(
    r"(?<![A-Za-z0-9+/])(?:"
    r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}"
    r"|github_pat_[A-Za-z0-9_]{80,}"
    r"|AKIA[0-9A-Z]{16}"
    r"|xox[abprs]-[A-Za-z0-9-]{10,}"
    r"|sk-[A-Za-z0-9_-]{20,}"
    r"|AIza[0-9A-Za-z_-]{35}"
    r"|hf_[A-Za-z0-9]{30,}"
    r"|glpat-[A-Za-z0-9_-]{20,}"
    r"|npm_[A-Za-z0-9]{36}"
    r"|[A-Za-z0-9+/]{40,}={0,2}"
    r"|[0-9a-fA-F]{64,}"
    r")(?![A-Za-z0-9+/])"
)

PEM_KEY_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
ASSIGNED_SECRET_RE = re.compile(
    r"(?i)\b(api[_-]?key|secret|token|password|passwd|pwd|access[_-]?key|"
    r"private[_-]?key|auth[_-]?key)\b['\"]?(\s*[:=]\s*)(['\"]?)([^\s'\"]{6,})"
)


def redact_secrets(text: str) -> str:
    """Sensor token/sekret sebelum teks masuk ke laporan."""
    text = PEM_KEY_RE.sub("[redacted]", text)
    text = SECRET_RE.sub("[redacted]", text)
    return ASSIGNED_SECRET_RE.sub(
        lambda m: f"{m.group(1)}{m.group(2)}{m.group(3)}[redacted]", text
    )

HIDDEN_ALLOW = {
    ".gitignore",
    ".gitattributes",
    ".editorconfig",
    ".env.example",
    ".env.sample",
    ".env.template",
    ".prettierrc",
    ".prettierrc.json",
    ".eslintrc",
    ".eslintrc.json",
    ".babelrc",
    ".babelrc.json",
    ".nvmrc",
    ".node-version",
    ".python-version",
    ".dockerignore",
    ".npmrc",
    ".yarnrc",
    ".gitlab-ci.yml",
    ".DS_Store",
}

INSTALL_LIFECYCLE = {
    "preinstall",
    "install",
    "postinstall",
    "prepare",
    "prepublish",
    "prepublishOnly",
    "prepack",
    "postpack",
}

# Aturan yang hanya relevan untuk bahasa/lingkungan tertentu, plus penurunan
# tingkat keparahan untuk pola yang sah-sah saja (mis. child_process di build).
RULE_SCOPES: dict[str, set[str]] = {
    "JS_CHILD_PROCESS": JS_EXTS,
    "JS_PROCESS_BINDING": JS_EXTS,
    "JS_EVAL_B64": JS_EXTS,
    "PY_OS_SYSTEM": PY_EXTS,
    "PY_OS_POPEN": PY_EXTS,
    "PY_SUBPROCESS_SHELL": PY_EXTS,
    "PY_EXEC_ENCODED": PY_EXTS,
    "PY_PICKLE": PY_EXTS,
    "PHP_EVAL_ENCODED": PHP_EXTS,
    "PHP_SYSTEM": PHP_EXTS,
    "RUBY_SYSTEM": RB_EXTS,
    "JAVA_EXEC": JAVA_EXTS,
    "PS_IEX": PS_EXTS,
    "PS_ENCODED": PS_EXTS,
    "PS_DOWNLOAD": PS_EXTS,
    "PS_HIDDEN": PS_EXTS,
    "B64_DECODE_PIPE_SH": SHELL_CONTEXT_EXTS,
    "SH_EVAL_B64": SHELL_CONTEXT_EXTS,
    "SH_DEV_TCP": SHELL_CONTEXT_EXTS,
    "REVERSE_SHELL": SHELL_CONTEXT_EXTS,
    "PERSIST_RC": SHELL_CONTEXT_EXTS,
    "CRON_WRITE": SHELL_CONTEXT_EXTS,
    "SSH_KEYS_WRITE": SHELL_CONTEXT_EXTS,
}

RULE_SEVERITY_OVERRIDES = {
    "JS_CHILD_PROCESS": "LOW",
}


@dataclass
class Scanner:
    max_files: int = DEFAULT_MAX_FILES
    max_total_bytes: int = DEFAULT_MAX_BYTES
    exclude: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    _seen: set[tuple[str, str | None, int | None, str]] = field(default_factory=set)
    files_scanned: int = 0
    bytes_scanned: int = 0
    truncated_files: int = 0
    incomplete_reasons: list[str] = field(default_factory=list)

    def mark_incomplete(self, reason: str) -> None:
        if reason not in self.incomplete_reasons:
            self.incomplete_reasons.append(reason)

    def _is_excluded(self, rel: str) -> bool:
        name = rel.rsplit("/", 1)[-1]
        for pattern in self.exclude:
            if fnmatch.fnmatch(rel, pattern):
                return True
            if "/" not in pattern and fnmatch.fnmatch(name, pattern):
                return True
        return False

    def add_finding(
        self,
        severity: str,
        rule_id: str,
        category: str,
        message: str,
        file: str | None = None,
        line: int | None = None,
        snippet: str | None = None,
    ) -> None:
        # message ikut jadi bagian key: temuan repo-level (file/line None) bisa
        # punya rule_id sama untuk lokasi berbeda, mis. node_modules vs .venv.
        key = (rule_id, file, line, message)
        if key in self._seen:
            return
        self._seen.add(key)
        self.findings.append(
            Finding(
                rule_id=rule_id,
                severity=severity,
                category=category,
                message=message,
                file=file,
                line=line,
                snippet=snippet,
            )
        )

    def add_rule(self, rule: Rule, file: str, line: int, snippet: str | None) -> None:
        self.add_finding(rule.severity, rule.id, rule.category, rule.message, file, line, snippet)

    def scan_tree(self, root: Path) -> None:
        self._scan_deps(root)

        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dirnames[:] = sorted(
                d
                for d in dirnames
                if d not in SKIP_DIRS
                and not self._is_excluded((Path(dirpath) / d).relative_to(root).as_posix())
            )

            for filename in sorted(filenames):
                if self.files_scanned >= self.max_files or self.bytes_scanned >= self.max_total_bytes:
                    self.mark_incomplete("batas maksimum file/byte tercapai; hasil tidak lengkap")
                    break

                path = Path(dirpath) / filename
                rel = path.relative_to(root).as_posix()

                if self._is_excluded(rel):
                    continue

                try:
                    if path.is_symlink():
                        self._handle_symlink(path, rel, root)
                        continue
                    size = path.stat().st_size
                except OSError:
                    continue

                if size == 0:
                    continue

                if size > 20 * 1024 * 1024:
                    self.add_finding(
                        "MEDIUM",
                        "HUGE_FILE",
                        "file",
                        f"File sangat besar ({size / 1024 / 1024:.1f} MB) — periksa apakah memang perlu di repo",
                        rel,
                    )
                elif size > 5 * 1024 * 1024:
                    self.add_finding(
                        "INFO",
                        "LARGE_FILE",
                        "file",
                        f"File besar ({size / 1024 / 1024:.1f} MB)",
                        rel,
                    )

                if self.files_scanned >= self.max_files or self.bytes_scanned >= self.max_total_bytes:
                    self.mark_incomplete("batas maksimum file/byte tercapai; hasil tidak lengkap")
                    break

                try:
                    with path.open("rb") as fh:
                        data = fh.read(MAX_READ_BYTES)
                except OSError:
                    continue

                self.bytes_scanned += len(data)
                self.files_scanned += 1

                if len(data) == MAX_READ_BYTES and size > MAX_READ_BYTES:
                    self.truncated_files += 1
                    self.add_finding(
                        "INFO",
                        "TRUNCATED_SCAN",
                        "file",
                        f"File {size / 1024 / 1024:.1f} MB; hanya 2 MB awal dipindai",
                        rel,
                    )

                self._scan_blob(path, rel, data, root)

    def _scan_deps(self, root: Path) -> None:
        for name in ("node_modules", ".venv", "venv"):
            if (root / name).is_dir():
                self.add_finding(
                    "MEDIUM",
                    "COMMITTED_DEPENDENCIES",
                    "repo-meta",
                    f"{name}/ tercommit — biasanya seharusnya di .gitignore; malware bisa disembunyikan di sini "
                    "(isi direktori ini tidak dipindai)",
                    None,
                )

        if (root / ".gitmodules").is_file():
            self.add_finding(
                "INFO",
                "SUBMODULES",
                "repo-meta",
                ".gitmodules terdeteksi — isi submodule tidak dipindai; periksa manual",
                None,
            )

        if (root / "setup.py").is_file():
            self.add_finding(
                "INFO",
                "PYTHON_BUILD",
                "build",
                "setup.py ada — pip install bisa mengeksekusi kode build",
                "setup.py",
            )

        if (root / "Dockerfile").is_file():
            self.add_finding(
                "INFO",
                "DOCKERFILE",
                "build",
                "Dockerfile ada — kode bisa dieksekusi saat build image",
                "Dockerfile",
            )

        for name in ("install.sh", "setup.sh", "bootstrap.sh", "build.sh", "deploy.sh"):
            if (root / name).is_file():
                self.add_finding(
                    "INFO",
                    "ROOT_INSTALL_SCRIPT",
                    "build",
                    f"Script instalasi/build di root: {name}",
                    name,
                )

    def _scan_blob(self, path: Path, rel: str, data: bytes, root: Path) -> None:
        ext = path.suffix.lower()

        if data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
            text = data.decode("utf-16", errors="ignore")
        elif b"\x00" in data[:8192]:
            self._handle_binary(path, rel, data, ext)
            return
        else:
            text = data.decode("utf-8", errors="ignore")

        self._scan_text(rel, text, ext)
        self._check_obfuscation(rel, text)
        self._handle_hidden(path, rel)

        if path.name == "package.json":
            self.scan_package_json(path, root, text)

    def _scan_text(self, rel: str, text: str, ext: str) -> None:
        lines = text.splitlines()
        seen: set[tuple[str, int]] = set()

        for lineno, line in enumerate(lines, 1):
            for match in COMBINED_LINE_RE.finditer(line):
                idx = int(match.lastgroup.split("_")[1])
                rule = LINE_RULES[idx]
                scope = RULE_SCOPES.get(rule.id, rule.scope)
                if scope and ext not in scope:
                    continue
                if (rule.id, lineno) in seen:
                    continue
                seen.add((rule.id, lineno))
                snippet = None if rule.redact else make_snippet(line)
                severity = RULE_SEVERITY_OVERRIDES.get(rule.id, rule.severity)
                if severity == rule.severity:
                    self.add_rule(rule, rel, lineno, snippet)
                else:
                    self.add_finding(
                        severity,
                        rule.id,
                        rule.category,
                        rule.message,
                        rel,
                        lineno,
                        snippet,
                    )

        if not re.search(r"\.min\.(js|css)$", rel, re.IGNORECASE):
            for lineno, line in enumerate(lines, 1):
                if len(line) > 5000:
                    self.add_finding(
                        "INFO",
                        "LONG_LINE",
                        "file",
                        f"Baris ke-{lineno} sangat panjang ({len(line):,} chars) — mungkin minifikasi/obfuscation",
                        rel,
                        lineno,
                    )
                    break

    def _check_obfuscation(self, rel: str, text: str) -> None:
        exec_kw = bool(EXEC_KW_RE.search(text))
        lines = text.splitlines()
        reported = 0

        for regex, label in ((B64_BLOB_RE, "base64"), (HEX_BLOB_RE, "hex")):
            for match in regex.finditer(text):
                if reported >= 3:
                    return
                reported += 1
                line_no = text.count("\n", 0, match.start()) + 1
                line = lines[line_no - 1] if 0 <= line_no - 1 < len(lines) else ""
                window = text[max(0, match.start() - 200): match.end() + 200]
                if BLOB_CODE_RE.search(line) or BLOB_CODE_RE.search(window):
                    self.add_finding(
                        "HIGH",
                        "OBFUSCATED_BLOB",
                        "obfuscation",
                        f"Blob {label} panjang ({len(match.group(0)):,} chars) di garis/lingkungan yang memakai decode/eval",
                        rel,
                        line_no,
                        f"{label} blob {len(match.group(0)):,} chars",
                    )
                else:
                    self.add_finding(
                        "INFO",
                        "BLOB_DATA",
                        "obfuscation",
                        f"Blob {label} panjang ({len(match.group(0)):,} chars) — bisa jadi data/aset, bukan kode",
                        rel,
                        line_no,
                        f"{label} blob {len(match.group(0)):,} chars",
                    )

        if exec_kw:
            if len(re.findall(r"\\x[0-9a-fA-F]{2}", text)) >= 30:
                self.add_finding(
                    "INFO",
                    "ESCAPE_BLOB",
                    "obfuscation",
                    "Banyak escape \\xHH (mungkin obfuscation; periksa konteksnya)",
                    rel,
                )
            if len(re.findall(r"\\u[0-9a-fA-F]{4}", text)) >= 100:
                self.add_finding(
                    "INFO",
                    "UNICODE_ESCAPE",
                    "obfuscation",
                    "Banyak escape unicode \\uXXXX (mungkin obfuscation)",
                    rel,
                )

    def _handle_binary(self, path: Path, rel: str, data: bytes, ext: str) -> None:
        magic = None
        for signature, label in BINARY_MAGICS:
            if data.startswith(signature):
                magic = label
                break

        high_ext = ext in BINARY_EXTS_HIGH
        medium_ext = ext in BINARY_EXTS_MEDIUM

        if magic:
            if ext in SOURCE_EXTS or ext in SCRIPT_EXTS:
                severity = "HIGH"
                message = (
                    f"File berisi biner ({magic}) tetapi ekstensinya '{ext}' — "
                    "indikasi penyamaran/packing"
                )
            elif high_ext:
                severity = "HIGH"
                message = f"File biner/eksekusi ({magic}) dengan ekstensi '{ext}'"
            else:
                severity = "MEDIUM"
                message = f"File biner/terkompilasi ({magic}) terdeteksi"
        elif high_ext:
            severity = "HIGH"
            message = f"Ekstensi file executable/biner '{ext}' tetapi isinya tampak teks"
        elif medium_ext:
            severity = "MEDIUM"
            message = f"File '{ext}' biasanya biner/terkompilasi"
        else:
            return

        self.add_finding(severity, "BINARY_FILE", "biner", message, rel)

    def _handle_hidden(self, path: Path, rel: str) -> None:
        name = path.name
        if not name.startswith(".") or name in HIDDEN_ALLOW:
            return

        ext = path.suffix.lower()
        # os.access(X_OK) tidak bermakna di Windows; di sana hanya ekstensi
        # skrip yang menandakan file tersembunyi itu berbahaya.
        executable = ext in SCRIPT_EXTS or (os.name != "nt" and os.access(path, os.X_OK))
        if executable:
            severity = "HIGH"
            message = f"File tersembunyi yang dapat dieksekusi/berupa skrip ({name})"
        elif name in {".env", ".env.local", ".env.production", ".env.development"}:
            severity = "MEDIUM"
            message = f"File environment '{name}' berisi konfigurasi rahasia; jangan di-commit"
        elif name in {".htaccess", ".htpasswd"}:
            severity = "MEDIUM"
            message = f"File '{name}' bisa mengubah aturan web/akses; periksa isinya"
        elif name in {".bashrc", ".bash_profile", ".zshrc", ".profile", ".bash_login"}:
            severity = "MEDIUM"
            message = f"File shell config '{name}' ada di repo; bisa dieksekusi di lingkungan tertentu"
        else:
            # File tersembunyi non-skrip/non-rahasia tidak perlu jadi temuan;
            # aturan konten (webhook, URL IP, sekret, dll.) tetap memeriksanya.
            return

        self.add_finding(severity, "HIDDEN_FILE", "file-tersembunyi", message, rel)

    def _handle_symlink(self, path: Path, rel: str, root: Path) -> None:
        try:
            target = os.readlink(path)
            resolved = path.resolve(strict=False)
            resolved.relative_to(root.resolve())
            inside = True
        except (OSError, ValueError):
            inside = False
            target = os.readlink(path) if path.is_symlink() else "?"

        if inside:
            self.add_finding("INFO", "SYMLINK", "symlink", f"Symlink internal ke '{target}'", rel)
        else:
            self.add_finding(
                "MEDIUM",
                "SYMLINK_OUTSIDE",
                "symlink",
                f"Symlink menunjuk ke luar repositori: '{target}'",
                rel,
            )

    def scan_package_json(self, path: Path, root: Path, text: str) -> None:
        rel = path.relative_to(root).as_posix()
        try:
            data = json.loads(text.lstrip("\ufeff"))
        except ValueError:
            self.add_finding("MEDIUM", "JSON_INVALID", "metadata", "package.json tidak valid JSON", rel)
            return

        scripts = data.get("scripts")
        if not isinstance(scripts, dict):
            return

        for name, cmd in scripts.items():
            if name not in INSTALL_LIFECYCLE or not isinstance(cmd, str):
                continue
            line = next(
                (i for i, l in enumerate(text.splitlines(), 1) if f'"{name}"' in l),
                None,
            )
            dangerous = any(
                RULE_SEVERITY_OVERRIDES.get(rule.id, rule.severity) in {"HIGH", "CRITICAL"}
                and re.search(rule.pattern, cmd, re.IGNORECASE)
                for rule in LINE_RULES
            )
            severity = "HIGH" if dangerous else "MEDIUM"
            safe_cmd = redact_secrets(cmd[:160])
            message = f"Script lifecycle '{name}' akan dijalankan saat instal: {safe_cmd}"
            if dangerous:
                message += " — pola unduh/eksekusi berbahaya terdeteksi"
            self.add_finding(severity, "INSTALL_LIFECYCLE", "install-hook", message, rel, line)


def make_snippet(line: str) -> str:
    text = redact_secrets(line.strip())
    if len(text) > 300:
        text = text[:300] + "..."
    return text


def parse_target(target: str) -> dict[str, str]:
    s = target.strip().rstrip("/")

    if re.match(r"^https?://(?:www\.)?github\.com/", s, re.IGNORECASE):
        s2 = re.sub(r"^https?://(?:www\.)?github\.com/", "", s, flags=re.IGNORECASE)
        s2 = re.sub(r"\.git/?$", "", s2)
        parts = s2.split("/")
        if len(parts) >= 2:
            owner, repo = parts[0], parts[1]
            return {
                "kind": "github",
                "owner": owner,
                "repo": repo,
                "clone_url": f"https://github.com/{owner}/{repo}.git",
            }

    m = re.match(r"^git@github\.com:([^/]+)/([^/]+?)(?:\.git)?$", s)
    if m:
        owner, repo = m.group(1), m.group(2)
        return {
            "kind": "github",
            "owner": owner,
            "repo": repo,
            "clone_url": f"https://github.com/{owner}/{repo}.git",
        }

    return {"kind": "git", "clone_url": s}


def clone_repo(url: str, dest: Path) -> None:
    cmd = ["git", "clone", "--depth", "1", "--single-branch", "--quiet", url, str(dest)]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=1200)
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout).strip()
        raise RuntimeError(f"git clone gagal: {err[:500]}")


def remove_tree(path: Path) -> None:
    """Hapus direktori, termasuk file read-only (umum di hasil git clone Windows)."""

    def retry(func, p, _exc) -> None:
        try:
            os.chmod(p, 0o700)
            func(p)
        except OSError:
            pass

    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=retry)
    else:
        shutil.rmtree(path, onerror=retry)


def git_info(root: Path) -> tuple[str | None, str | None]:
    def run(*args: str) -> str:
        try:
            proc = subprocess.run(
                ["git", "-C", str(root), *args],
                capture_output=True,
                text=True,
                timeout=20,
            )
            return proc.stdout.strip()
        except (OSError, subprocess.SubprocessError):
            return ""

    branch = run("rev-parse", "--abbrev-ref", "HEAD") or None
    commit = run("rev-parse", "HEAD") or None
    return branch, commit


def fetch_github_metadata(owner: str, repo: str) -> dict[str, Any]:
    url = f"https://api.github.com/repos/{quote(owner)}/{quote(repo)}"
    req = urllib.request.Request(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": f"{TOOL}/{VERSION}",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            data = json.load(resp)
    except Exception as exc:  # noqa: BLE001 - metadata opsional
        return {"error": str(exc)}

    age_days = None
    try:
        created = datetime.fromisoformat(data["created_at"].replace("Z", "+00:00"))
        age_days = max(0, (datetime.now(timezone.utc) - created).days)
    except (KeyError, ValueError):
        pass

    license_obj = data.get("license") or {}
    return {
        "full_name": data.get("full_name"),
        "description": data.get("description"),
        "created_at": data.get("created_at"),
        "age_days": age_days,
        "stars": data.get("stargazers_count"),
        "forks": data.get("forks_count"),
        "archived": data.get("archived"),
        "disabled": data.get("disabled"),
        "fork": data.get("fork"),
        "size_kb": data.get("size"),
        "license": license_obj.get("spdx_id") if license_obj else None,
        "owner_type": (data.get("owner") or {}).get("type"),
        "default_branch": data.get("default_branch"),
    }


def metadata_findings(meta: dict[str, Any], scanner: Scanner) -> None:
    if "error" in meta:
        return

    age_days = meta.get("age_days")
    stars = meta.get("stars") or 0
    if age_days is not None and age_days < 30 and stars < 5:
        scanner.add_finding(
            "MEDIUM",
            "NEW_LOW_POP",
            "repo-meta",
            f"Repository sangat baru ({age_days} hari) dan sedikit populer ({stars} bintang) — "
            "risiko typo-squat/kompromi akun",
        )

    if meta.get("fork"):
        scanner.add_finding("INFO", "FORK_REPO", "repo-meta", "Repository adalah fork dari proyek lain")

    if meta.get("archived"):
        scanner.add_finding("INFO", "ARCHIVED_REPO", "repo-meta", "Repository di-archive")

    if not meta.get("license"):
        scanner.add_finding("INFO", "NO_LICENSE", "repo-meta", "Tidak ada lisensi terdeteksi")

    size_kb = meta.get("size_kb") or 0
    if size_kb > 500_000:
        scanner.add_finding(
            "MEDIUM",
            "HUGE_REPO",
            "repo-meta",
            f"Repository sangat besar ({size_kb / 1024:.0f} MB menurut GitHub)",
        )


def mask_url(url: str) -> str:
    return re.sub(r"(?i)\b(https?://)([^/@\s:]+):([^@\s]+)@", r"\1\2:[REDACTED]@", url)


def build_result(
    target: str,
    repo_info: dict[str, Any],
    metadata: dict[str, Any],
    scanner: Scanner,
    metadata_status: str = "not_applicable",
) -> dict[str, Any]:
    safe_repo = dict(repo_info)
    if safe_repo.get("url"):
        safe_repo["url"] = mask_url(safe_repo["url"])
    if safe_repo.get("input"):
        safe_repo["input"] = mask_url(safe_repo["input"])
    findings = sorted(
        (asdict(f) for f in scanner.findings),
        key=lambda f: (
            SEVERITY_ORDER.get(f["severity"], 9),
            f.get("file") or "",
            f.get("line") or 0,
        ),
    )

    summary = {
        "critical": sum(1 for f in findings if f["severity"] == "CRITICAL"),
        "high": sum(1 for f in findings if f["severity"] == "HIGH"),
        "medium": sum(1 for f in findings if f["severity"] == "MEDIUM"),
        "low": sum(1 for f in findings if f["severity"] == "LOW"),
        "info": sum(1 for f in findings if f["severity"] == "INFO"),
    }

    severities = {f["severity"] for f in findings}
    if "CRITICAL" in severities or "HIGH" in severities:
        verdict = "HIGH_RISK"
    elif "MEDIUM" in severities:
        verdict = "SUSPICIOUS"
    elif scanner.incomplete_reasons:
        verdict = "INCOMPLETE"
    else:
        verdict = "CLEAN"

    labels = {
        "HIGH_RISK": "TINGGI — JANGAN INSTALL; tinjau semua temuan tinggi/kritikal",
        "SUSPICIOUS": "PERLU REVIEW — ada temuan medium (bisa sah); baca konteks sebelum instal",
        "INCOMPLETE": "TIDAK LENGKAP — pindai tidak selesai; jangan anggap bersih",
        "CLEAN": "BERSIH MENURUT HEURISTIK — bukan jaminan mutlak",
    }
    verdict_label = labels[verdict]
    if verdict == "CLEAN" and metadata_status == "not_applicable":
        verdict_label = (
            "BERSIH (FILE SAJA) — metadata tidak berlaku (path lokal); bukan jaminan mutlak"
        )
    elif verdict == "CLEAN" and metadata_status != "ok":
        verdict_label = (
            "BERSIH (FILE SAJA) — metadata tidak diverifikasi; bukan jaminan mutlak"
        )

    return {
        "tool": TOOL,
        "version": VERSION,
        "target": mask_url(target),
        "repo": safe_repo,
        "metadata": metadata,
        "metadata_status": metadata_status,
        "summary": summary,
        "verdict": verdict,
        "verdict_label": verdict_label,
        "findings": findings,
        "scan": {
            "files_scanned": scanner.files_scanned,
            "bytes_scanned": scanner.bytes_scanned,
            "truncated_files": scanner.truncated_files,
            "incomplete": bool(scanner.incomplete_reasons),
            "incomplete_reasons": list(scanner.incomplete_reasons),
        },
    }


def render_human(result: dict[str, Any]) -> str:
    lines: list[str] = []
    lines.append("REPO GUARD — hasil pemindaian statis")
    lines.append("=" * 64)
    lines.append(f"Target   : {result['target']}")

    repo = result.get("repo") or {}
    if repo.get("url"):
        lines.append(
            f"Clone    : {repo['url']} "
            f"(branch {repo.get('branch') or '?'}, commit {str(repo.get('commit') or '?')[:12]})"
        )

    meta = result.get("metadata") or {}
    if "error" not in meta and meta:
        license_name = meta.get("license") or "tanpa lisensi"
        lines.append(
            f"GitHub   : {meta.get('full_name') or '?'} | ⭐ {meta.get('stars') or 0} | "
            f"forks {meta.get('forks') or 0} | dibuat {(meta.get('created_at') or '?')[:10]} | "
            f"lisensi {license_name}"
        )
    elif meta.get("error"):
        lines.append(f"GitHub   : metadata tidak diambil ({meta['error']})")

    metadata_status = result.get("metadata_status")
    if metadata_status == "skipped":
        lines.append("Metadata : dilewati (--no-metadata); verdict hanya dari isi file")
    elif metadata_status == "not_applicable":
        lines.append("Metadata : tidak berlaku (path lokal)")

    summary = result["summary"]
    lines.append("")
    lines.append(
        f"Ringkasan: kritikal {summary['critical']} | tinggi {summary['high']} | "
        f"sedang {summary['medium']} | rendah {summary['low']} | info {summary['info']}"
    )
    lines.append(f"VERDICT  : {result['verdict_label']}")
    lines.append("")

    ordered = result["findings"]
    important = [f for f in ordered if f["severity"] in {"CRITICAL", "HIGH", "MEDIUM"}]
    infos = [f for f in ordered if f["severity"] not in {"CRITICAL", "HIGH", "MEDIUM"}]

    def print_findings(items: list[dict[str, Any]], limit: int | None = None) -> None:
        selected = items if limit is None else items[:limit]
        for f in selected:
            location = f.get("file") or "repo"
            if f.get("line"):
                location += f":{f['line']}"
            lines.append(f"  [{f['severity']}] {location} — {f['message']}")
            if f.get("snippet"):
                snippet = f["snippet"].replace("\n", " ")[:300]
                lines.append(f"          {snippet}")
        if limit is not None and len(items) > limit:
            lines.append(f"  ... dan {len(items) - limit} temuan lainnya (lihat JSON)")

    if important:
        lines.append("TEMUAN YANG PERLU TINJAUAN")
        lines.append("-" * 64)
        print_findings(important)
        lines.append("")

    if infos:
        lines.append("INFO / BISA NORMAL")
        lines.append("-" * 64)
        print_findings(infos, limit=40)
        lines.append("")

    scan = result["scan"]
    lines.append(
        f"Pindai: {scan['files_scanned']:,} file, {scan['bytes_scanned'] / 1024 / 1024:.1f} MB"
    )
    if scan.get("truncated_files"):
        lines.append(f"CATATAN: {scan['truncated_files']} file > 2 MB hanya sebagian dipindai")
    for reason in scan.get("incomplete_reasons") or []:
        lines.append(f"CATATAN: {reason}")
    lines.append("")
    lines.append(
        "Catatan: analisis statis/heuristik, bukan jaminan. Untuk repo berisiko tinggi, "
        "jalankan di VM/container dan jangan jalankan skrip instalasi sebelum meninjau."
    )
    return "\n".join(lines)


def exit_code_for(result: dict[str, Any]) -> int:
    if result["verdict"] == "HIGH_RISK":
        return 2
    if result["verdict"] == "SUSPICIOUS":
        return 1
    if result["verdict"] == "INCOMPLETE":
        return 3
    return 0


def configure_stdio() -> None:
    """Cegah crash Unicode saat output di-redirect di Windows (mis. cp1252)."""
    if os.name != "nt":
        return
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="repoguard",
        description="Pemindai statis repo GitHub/path sebelum dipasang.",
        epilog=(
            "Kode keluar: 0 = bersih menurut heuristik, 1 = ada temuan medium, "
            "2 = ada temuan tinggi/kritikal, 3 = error/pindai tidak lengkap."
        ),
    )
    parser.add_argument("target", help="URL GitHub/Git atau path lokal repo")
    parser.add_argument("--json", action="store_true", help="cetak hasil sebagai JSON")
    parser.add_argument("--json-out", metavar="FILE", help="tulis hasil JSON ke FILE")
    parser.add_argument("--keep", action="store_true", help="simpan repo hasil klone")
    parser.add_argument("--max-files", type=int, default=DEFAULT_MAX_FILES)
    parser.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_BYTES)
    parser.add_argument(
        "--no-metadata",
        action="store_true",
        help="lewati API GitHub (verdict hanya dari isi file)",
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="PATTERN",
        help="lewati path yang cocok dengan pola fnmatch (boleh diulang), mis. --exclude 'tests/*'",
    )
    parser.add_argument("--version", action="version", version=f"{TOOL} {VERSION}")
    return parser


def main(argv: list[str] | None = None) -> int:
    configure_stdio()
    args = build_parser().parse_args(argv)
    scanner = Scanner(
        max_files=args.max_files,
        max_total_bytes=args.max_bytes,
        exclude=args.exclude,
    )
    tmp_dir: Path | None = None

    try:
        target_path = Path(args.target)
        if target_path.exists():
            if not target_path.is_dir():
                print(f"{TOOL}: error: path bukan direktori: {args.target}", file=sys.stderr)
                return 3
            root = target_path.resolve()
            repo_info: dict[str, Any] = {
                "input": args.target,
                "url": None,
                "owner": None,
                "name": None,
                "branch": None,
                "commit": None,
            }
        else:
            parsed = parse_target(args.target)
            tmp_dir = Path(tempfile.mkdtemp(prefix="repoguard-"))
            dest = tmp_dir / "repo"
            clone_repo(parsed["clone_url"], dest)
            root = dest
            branch, commit = git_info(root)
            repo_info = {
                "input": args.target,
                "url": parsed.get("clone_url"),
                "owner": parsed.get("owner"),
                "name": parsed.get("repo"),
                "branch": branch,
                "commit": commit,
            }

        scanner.scan_tree(root)

        if scanner.files_scanned == 0:
            scanner.mark_incomplete("tidak ada file berisi yang bisa dipindai")

        if args.no_metadata:
            metadata: dict[str, Any] = {}
            metadata_status = "skipped"
        elif repo_info.get("owner") and repo_info.get("name"):
            metadata = fetch_github_metadata(repo_info["owner"], repo_info["name"])
            if "error" in metadata:
                metadata_status = "error"
                scanner.mark_incomplete(
                    f"metadata GitHub tidak tersedia ({str(metadata['error'])[:200]}); "
                    "hasil hanya dari pemindaian file"
                )
            else:
                metadata_status = "ok"
                metadata_findings(metadata, scanner)
        else:
            metadata = {}
            metadata_status = "not_applicable"

        result = build_result(args.target, repo_info, metadata, scanner, metadata_status)

        if args.json_out:
            Path(args.json_out).write_text(
                json.dumps(result, indent=2, ensure_ascii=False),
                encoding="utf-8",
            )

        if args.json:
            print(json.dumps(result, indent=2, ensure_ascii=False))
        elif not args.json_out:
            print(render_human(result))

        return exit_code_for(result)

    except Exception as exc:  # noqa: BLE001 - CLI harus memberi pesan jelas
        print(f"{TOOL}: error: {exc}", file=sys.stderr)
        return 3
    finally:
        if tmp_dir is not None:
            if args.keep:
                print(f"Clone disimpan di: {tmp_dir}", file=sys.stderr)
            else:
                remove_tree(tmp_dir)


if __name__ == "__main__":
    raise SystemExit(main())