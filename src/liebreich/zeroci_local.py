#!/usr/bin/env python3
"""Zero-Egress, Zero-Dependency, O(N) ZeroCI-Compatible CI/CD Security Pre-Flight Auditor.

Pure Python 3 standard-library engine (0 pip dependencies, 0 network calls, 0 shell execution).
Audits `.github/workflows/*.{yml,yaml}`, `action.{yml,yaml}`, `Dockerfile*`, and `*compose*.{yml,yaml}`
with deterministic ZeroCI rule IDs (`ZC-GHA-*`, `ZC-DKR-*`, `ZC-CMP-*`), realpath symlink jail,
100% secret redaction (`[REDACTED len=N]`), SHA-256 file manifest, and SARIF 2.1.0 export.

Full IDE extension (VS Code, Cursor, Windsurf, VSCodium) & Homebrew CLI:
  https://liebreichsoftware.com/apps/zeroci/
  brew install liebreich-software/tap/zeroci
"""

from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path
from typing import Any

ZEROCI_PRODUCT_URL = "https://liebreichsoftware.com/apps/zeroci/"
ZEROCI_REPO_URL = "https://github.com/Liebreich-Software/zeroci"
SUPPORTED_TARGETS_LABEL = ".github/workflows/*.{yml,yaml}, action.{yml,yaml}, Dockerfile*, *compose*.{yml,yaml}"

SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        "dist",
        "build",
        "out",
        "target",
        ".next",
        ".nuxt",
        "__pycache__",
        ".pytest_cache",
        ".venv",
        "venv",
        "vendor",
    }
)
MAX_SAFETY_DEPTH = 64

DKR_PREFIX_RE = re.compile(r"^dockerfile\.[a-z0-9._-]+$", re.IGNORECASE)
DKR_SUFFIX_RE = re.compile(r"^[a-z0-9._-]+\.dockerfile$", re.IGNORECASE)
COMPOSE_RE = re.compile(r"^(?:docker-)?compose(?:\.[a-z0-9._-]+)?\.ya?ml$", re.IGNORECASE)
SHA40_RE = re.compile(r"^[0-9a-f]{40}$", re.IGNORECASE)
DIGEST64_RE = re.compile(r"@sha256:[0-9a-f]{64}$", re.IGNORECASE)
SHELL_BIN_RE = re.compile(r"^(?:sudo\s+)?(?:/(?:usr/)?bin/)?(?:sh|bash|zsh|ash|dash)(?:\s|$|[;&|)])", re.IGNORECASE)
SENSITIVE_PORTS: frozenset[int] = frozenset({22, 23, 2375, 2376, 3306, 3389, 5432, 5672, 6379, 9200, 27017})
COMPOSE_SENSITIVE_PORTS: frozenset[int] = frozenset({2375, 2376, 3306, 5432, 5672, 6379, 9200, 27017})

SECRET_KEY_TOKENS: tuple[str, ...] = (
    "secret",
    "password",
    "passwd",
    "token",
    "api_key",
    "apikey",
    "private_key",
    "access_key",
    "auth_key",
    "client_secret",
    "jwt",
    "signing_key",
    "db_pass",
)
SAFE_PLACEHOLDER_VALUES: frozenset[str] = frozenset(
    {
        "",
        "true",
        "false",
        "0",
        "1",
        "none",
        "null",
        "changeme",
        "change_me",
        "example",
        "placeholder",
        "dummy",
        "test",
        "your_api_key",
        "your-api-key",
        "xxx",
        "todo",
        "redacted",
    }
)
KNOWN_SECRET_PREFIXES: tuple[str, ...] = (
    "ghp_",
    "gho_",
    "github_pat_",
    "sk_live_",
    "sk-proj-",
    "akia",
    "xoxb-",
    "xoxp-",
    "lb_live_",
    "-----begin ",
)
UNTRUSTED_GHA_TOKENS: tuple[str, ...] = (
    "github.event.issue.title",
    "github.event.issue.body",
    "github.event.pull_request.title",
    "github.event.pull_request.body",
    "github.event.pull_request.head.ref",
    "github.event.pull_request.head.label",
    "github.event.comment.body",
    "github.event.review.body",
    "github.event.review_comment.body",
    "github.event.discussion.title",
    "github.event.discussion.body",
    "github.event.head_commit.message",
    "github.head_ref",
)


def mask_secret_value(val: str) -> str:
    """Redact any literal secret value deterministically so raw secrets never appear in findings."""
    return f"[REDACTED len={len(val)}]"


def _unquote(val: str) -> str:
    s = val.strip()
    if len(s) >= 2 and ((s[0] == '"' and s[-1] == '"') or (s[0] == "'" and s[-1] == "'")):
        return s[1:-1]
    return s


def _strip_yaml_comment(line: str) -> str:
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1] in (" ", "\t"):
                return line[:idx]
    return line


def _is_safe_placeholder(val: str) -> bool:
    s = _unquote(val).strip()
    if not s:
        return True
    low = s.lower()
    if low in SAFE_PLACEHOLDER_VALUES:
        return True
    if (s.startswith("${") and s.endswith("}")) or (s.startswith("${{") and s.endswith("}}")):
        return True
    if s.startswith("$") and " " not in s and len(s) < 64:
        return True
    if (s.startswith("<") and s.endswith(">")) or (s.startswith("{{") and s.endswith("}}")):
        return True
    return False


def _is_secret_key_name(key: str) -> bool:
    low = key.strip().lower()
    if any(low.endswith(sfx) for sfx in ("_file", "_path", "_dir", "_url", "_host", "_port", "_enabled", "_mode")):
        return False
    return any(tok in low for tok in SECRET_KEY_TOKENS)


def _contains_known_secret_value(val: str) -> bool:
    low = val.lower()
    return any(pfx in low for pfx in KNOWN_SECRET_PREFIXES)


def _has_image_tag(image: str) -> bool:
    last_colon = image.rfind(":")
    if last_colon <= 0 or last_colon == len(image) - 1:
        return False
    last_slash = image.rfind("/")
    return last_colon > last_slash


def _has_pipe_to_shell(text: str) -> bool:
    """O(N) zero-ReDoS curl/wget pipe-to-shell detector."""
    pos = text.find("|")
    while pos != -1:
        r = pos + 1
        while r < len(text) and text[r] in (" ", "\t"):
            r += 1
        rhs = text[r : r + 48]
        if SHELL_BIN_RE.match(rhs):
            win_start = max(0, pos - 240)
            prev_pipe = text.rfind("|", 0, pos)
            prev_nl = text.rfind("\n", 0, pos)
            start = max(win_start, prev_pipe + 1, prev_nl + 1)
            lhs = text[start:pos].lower()
            if re.search(r"\b(?:curl|wget)\b", lhs):
                return True
        pos = text.find("|", pos + 1)
    return False


def _has_chmod_777(text: str) -> bool:
    """O(N) zero-ReDoS chmod 777 / a+rwx detector."""
    low = text.lower()
    if "777" not in low and "a+rwx" not in low:
        return False
    pos = low.find("chmod")
    while pos != -1:
        before_ok = pos == 0 or not (low[pos - 1].isalnum() or low[pos - 1] == "_")
        after_pos = pos + 5
        after_ok = after_pos < len(low) and low[after_pos].isspace()
        if before_ok and after_ok:
            tokens = low[after_pos:].split()
            for tok in tokens:
                if tok in ("777", "0777", "a+rwx"):
                    return True
                if tok.startswith("-") and tok[1:].isalpha():
                    continue
                break
        pos = low.find("chmod", pos + 5)
    return False


def _find_untrusted_gha_expr(text: str) -> str | None:
    """O(N) zero-ReDoS scanner for untrusted ${{ github.event.* }} expressions."""
    pos = text.find("${{")
    while pos != -1:
        end = text.find("}}", pos + 3)
        if end == -1:
            return None
        inner = text[pos + 3 : end].strip().lower()
        for tok in UNTRUSTED_GHA_TOKENS:
            if tok in inner:
                return tok
        if "github.event.commits[" in inner and ".message" in inner:
            return "github.event.commits[].message"
        pos = text.find("${{", end + 2)
    return None


def classify_target(base_name: str, in_workflows_dir: bool) -> str | None:
    """Classify a workspace filename into ZeroCI target kind or None."""
    if len(base_name) < 5:
        return None
    low = base_name.lower()
    if in_workflows_dir:
        return "gha_workflow" if low.endswith((".yml", ".yaml")) else None
    if low in ("action.yml", "action.yaml"):
        return "gha_action"
    if low == "dockerfile":
        return "dockerfile"
    if low.startswith("dockerfile.") and DKR_PREFIX_RE.match(base_name):
        return "dockerfile"
    if low.endswith(".dockerfile") and DKR_SUFFIX_RE.match(base_name):
        return "dockerfile"
    if low.endswith((".yml", ".yaml")) and "compose" in low and COMPOSE_RE.match(base_name):
        return "compose"
    return None


def discover_targets(root_dir: Path, *, max_files: int = 0) -> tuple[Path, list[dict[str, Any]], list[dict[str, str]]]:
    """Realpath-jailed workspace file discovery blocking file and directory symlink escapes."""
    root_real = Path(os.path.realpath(str(root_dir)))
    files: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []

    def walk(cur_dir: Path, rel_prefix: str, depth: int, in_dot_github: bool, in_workflows: bool) -> None:
        if depth > MAX_SAFETY_DEPTH:
            return
        if max_files > 0 and len(files) >= max_files:
            return
        try:
            entries = sorted(os.scandir(cur_dir), key=lambda e: e.name)
        except OSError:
            return
        for ent in entries:
            if max_files > 0 and len(files) >= max_files:
                return
            name = ent.name
            rel = f"{rel_prefix}/{name}" if rel_prefix else name
            if ent.is_symlink():
                skipped.append({"relPath": rel, "reason": "symlink_skipped"})
                continue
            if ent.is_dir(follow_symlinks=False):
                if name in SKIP_DIRS:
                    continue
                is_dot_gh = name == ".github"
                if name.startswith(".") and not is_dot_gh:
                    continue
                walk(
                    Path(ent.path),
                    rel,
                    depth + 1,
                    is_dot_gh,
                    in_dot_github and name.lower() == "workflows",
                )
            elif ent.is_file(follow_symlinks=False):
                kind = classify_target(name, in_workflows)
                if not kind:
                    continue
                real_candidate = Path(os.path.realpath(ent.path))
                try:
                    real_candidate.relative_to(root_real)
                except ValueError:
                    skipped.append({"relPath": rel, "reason": "path_escape_refused"})
                    continue
                files.append({"kind": kind, "relPath": rel, "fullPath": real_candidate})

    walk(root_real, "", 0, False, False)
    return root_real, files, skipped


def _scan_dockerfile(content: str, rel_path: str, findings: list[dict[str, Any]]) -> None:
    lines = content.splitlines()
    instructions: list[tuple[int, str, str]] = []
    i = 0
    while i < len(lines):
        raw = lines[i].strip()
        if not raw or raw.startswith("#"):
            i += 1
            continue
        start_line = i + 1
        parts: list[str] = []
        while True:
            cur = lines[i].strip()
            if cur and not cur.startswith("#"):
                if cur.endswith("\\"):
                    parts.append(cur[:-1].rstrip())
                else:
                    parts.append(cur)
                    break
            elif not parts:
                break
            i += 1
            if i >= len(lines):
                break
        joined = " ".join(p for p in parts if p).strip()
        if joined:
            sp = 0
            while sp < len(joined) and joined[sp].isalpha():
                sp += 1
            if sp > 0 and sp < len(joined) and joined[sp].isspace():
                instructions.append((start_line, joined[:sp].upper(), joined[sp + 1 :].strip()))
        i += 1

    stage_aliases: set[str] = set()
    stages: list[dict[str, Any]] = []

    for line_no, op, args in instructions:
        if op == "FROM":
            tokens = [t for t in args.split() if not t.startswith("--")]
            image = tokens[0] if tokens else ""
            if len(tokens) >= 3 and tokens[1].lower() == "as":
                stage_aliases.add(tokens[2].lower())
            stages.append({"image": image, "line": line_no, "has_non_root_user": False})
            low_img = image.lower()
            if image and low_img != "scratch" and not image.startswith("$") and low_img not in stage_aliases:
                if not DIGEST64_RE.search(image):
                    is_latest = low_img.endswith(":latest") or not _has_image_tag(image)
                    findings.append(
                        {
                            "ruleId": "ZC-DKR-001",
                            "severity": "error" if is_latest else "warning",
                            "file": rel_path,
                            "line": line_no,
                            "title": "Unpinned Dockerfile base image",
                            "message": f"Base image '{image}' is not pinned to an immutable @sha256 digest.",
                            "remediation": "Pin FROM image using '@sha256:<64-hex-digest>'.",
                        }
                    )
        elif op == "USER":
            if stages:
                user_tok = args.split()[0].strip().lower() if args.split() else ""
                is_root = user_tok in ("", "root", "0", "0:0", "root:root") or user_tok.startswith("0:") or user_tok.startswith("root:")
                stages[-1]["has_non_root_user"] = not is_root
        elif op in ("ENV", "ARG"):
            pairs: list[tuple[str, str]] = []
            if "=" in args:
                pos = 0
                n = len(args)
                while pos < n:
                    while pos < n and args[pos].isspace():
                        pos += 1
                    if pos >= n:
                        break
                    if args[pos].isalpha() or args[pos] == "_":
                        k_start = pos
                        pos += 1
                        while pos < n and (args[pos].isalnum() or args[pos] == "_"):
                            pos += 1
                        if pos < n and args[pos] == "=":
                            k_name = args[k_start:pos]
                            pos += 1
                            if pos < n and args[pos] in ('"', "'"):
                                q = args[pos]
                                v_start = pos
                                pos += 1
                                while pos < n and args[pos] != q:
                                    if args[pos] == "\\" and pos + 1 < n:
                                        pos += 2
                                    else:
                                        pos += 1
                                if pos < n and args[pos] == q:
                                    pos += 1
                                pairs.append((k_name, _unquote(args[v_start:pos])))
                            else:
                                v_start = pos
                                while pos < n and not args[pos].isspace():
                                    pos += 1
                                pairs.append((k_name, _unquote(args[v_start:pos])))
                            continue
                    while pos < n and not args[pos].isspace():
                        pos += 1
            else:
                parts = args.split(None, 1)
                if len(parts) == 2:
                    pairs.append((parts[0], _unquote(parts[1])))
            for key, val in pairs:
                if _is_safe_placeholder(val):
                    continue
                if _is_secret_key_name(key) or _contains_known_secret_value(val):
                    findings.append(
                        {
                            "ruleId": "ZC-DKR-003",
                            "severity": "error",
                            "file": rel_path,
                            "line": line_no,
                            "title": f"Hardcoded secret in Dockerfile {op}",
                            "message": f"{op} '{key}' contains a literal secret value ({mask_secret_value(val)}).",
                            "remediation": "Pass secrets via BuildKit --mount=type=secret or runtime environment variables.",
                        }
                    )
        elif op == "RUN":
            if _has_pipe_to_shell(args):
                findings.append(
                    {
                        "ruleId": "ZC-DKR-004",
                        "severity": "error",
                        "file": rel_path,
                        "line": line_no,
                        "title": "Remote script piped directly to shell in RUN",
                        "message": "curl/wget output piped directly into a shell without integrity verification.",
                        "remediation": "Download artifact, verify SHA-256 checksum, then execute.",
                    }
                )
            if _has_chmod_777(args):
                findings.append(
                    {
                        "ruleId": "ZC-DKR-006",
                        "severity": "error",
                        "file": rel_path,
                        "line": line_no,
                        "title": "Overly permissive chmod 777 in Dockerfile",
                        "message": "World-writable chmod 777 / a+rwx permissions detected in RUN instruction.",
                        "remediation": "Use least-privilege modes such as 0755 or 0640.",
                    }
                )
        elif op == "ADD":
            tokens = [t for t in args.split() if not t.startswith("--")]
            if tokens and tokens[0].lower().startswith(("http://", "https://")):
                findings.append(
                    {
                        "ruleId": "ZC-DKR-005",
                        "severity": "error",
                        "file": rel_path,
                        "line": line_no,
                        "title": "Remote URL in Dockerfile ADD",
                        "message": f"ADD fetches remote URL '{tokens[0]}' without checksum verification.",
                        "remediation": "Use COPY for local files or RUN curl + sha256sum verification.",
                    }
                )
            if len(tokens) >= 2 and tokens[0] in (".", "./") and tokens[-1] in (".", "./", "/"):
                findings.append(
                    {
                        "ruleId": "ZC-DKR-008",
                        "severity": "warning",
                        "file": rel_path,
                        "line": line_no,
                        "title": "Broad ADD . . context copy",
                        "message": "Broad context copy risks leaking .git, .env, or secret files into the image.",
                        "remediation": "Copy only required build directories and enforce a strict .dockerignore.",
                    }
                )
        elif op == "COPY":
            tokens = [t for t in args.split() if not t.startswith("--")]
            if len(tokens) >= 2 and tokens[0] in (".", "./") and tokens[-1] in (".", "./", "/"):
                findings.append(
                    {
                        "ruleId": "ZC-DKR-008",
                        "severity": "warning",
                        "file": rel_path,
                        "line": line_no,
                        "title": "Broad COPY . . context copy",
                        "message": "Broad context copy risks leaking .git, .env, or secret files into the image.",
                        "remediation": "Copy only required build files and verify .dockerignore excludes secrets.",
                    }
                )
        elif op == "EXPOSE":
            for tok in args.split():
                port_s = tok.split("/", 1)[0]
                if port_s.isdigit() and int(port_s) in SENSITIVE_PORTS:
                    findings.append(
                        {
                            "ruleId": "ZC-DKR-007",
                            "severity": "warning",
                            "file": rel_path,
                            "line": line_no,
                            "title": f"Risky port {port_s} exposed in Dockerfile",
                            "message": f"Dockerfile exposes sensitive admin/database port {port_s}.",
                            "remediation": "Avoid exposing SSH/DB/daemon ports directly; use private networks.",
                        }
                    )

    if stages:
        final = stages[-1]
        img_low = str(final["image"]).lower()
        is_distroless_nonroot = img_low == "scratch" or ":nonroot" in img_low or "-nonroot" in img_low
        if not final["has_non_root_user"] and not is_distroless_nonroot:
            findings.append(
                {
                    "ruleId": "ZC-DKR-002",
                    "severity": "error",
                    "file": rel_path,
                    "line": final["line"],
                    "title": "Final container stage runs as root",
                    "message": "Final Dockerfile stage does not switch to a non-root USER.",
                    "remediation": "Add a non-root USER instruction (e.g. 'USER 10001:10001') in the final stage.",
                }
            )


def _check_compose_port(spec: str) -> str | None:
    clean = _unquote(spec).strip()
    clean = re.sub(r"/(?:tcp|udp)$", "", clean, flags=re.IGNORECASE)
    if not clean:
        return None
    if clean.startswith("["):
        end_br = clean.find("]")
        if end_br != -1:
            host = clean[: end_br + 1].lower()
            rest = clean[end_br + 1 :].lstrip(":")
            if host == "[::1]":
                return None
            port_tok = rest.split(":", 1)[0]
            if port_tok.isdigit() and int(port_tok) in COMPOSE_SENSITIVE_PORTS:
                return clean
        return None
    parts = clean.split(":")
    if len(parts) == 3:
        host, host_port, _ = parts
        if host.lower() in ("127.0.0.1", "localhost", "::1"):
            return None
        if host_port.isdigit() and int(host_port) in COMPOSE_SENSITIVE_PORTS:
            return clean
        return None
    if len(parts) in (1, 2):
        port_tok = parts[0]
        if port_tok.isdigit() and int(port_tok) in COMPOSE_SENSITIVE_PORTS:
            return clean
    return None


def _scan_compose(content: str, rel_path: str, findings: list[dict[str, Any]]) -> None:
    lines = content.splitlines()
    in_env_indent: int | None = None
    in_ports_indent: int | None = None
    in_volumes_indent: int | None = None

    for idx, raw_line in enumerate(lines):
        line_no = idx + 1
        clean = _strip_yaml_comment(raw_line)
        stripped = clean.strip()
        if not stripped:
            continue
        indent = len(clean) - len(clean.lstrip(" "))

        if in_env_indent is not None and indent <= in_env_indent:
            in_env_indent = None
        if in_ports_indent is not None and indent <= in_ports_indent:
            in_ports_indent = None
        if in_volumes_indent is not None and indent <= in_volumes_indent:
            in_volumes_indent = None

        low = stripped.lower()

        if in_volumes_indent is not None and ("docker.sock" in low or "docker_engine" in low):
            findings.append(
                {
                    "ruleId": "ZC-CMP-002",
                    "severity": "error",
                    "file": rel_path,
                    "line": line_no,
                    "title": "Docker socket mounted into container",
                    "message": "Mounting docker.sock grants host-equivalent root privileges.",
                    "remediation": "Remove docker.sock mount or isolate via a scoped socket proxy.",
                }
            )
            continue

        if in_ports_indent is not None and stripped.startswith("-"):
            port_spec = stripped[1:].strip()
            bad = _check_compose_port(port_spec)
            if bad:
                findings.append(
                    {
                        "ruleId": "ZC-CMP-004",
                        "severity": "error",
                        "file": rel_path,
                        "line": line_no,
                        "title": "Sensitive service port exposed on 0.0.0.0",
                        "message": f"Port mapping '{bad}' binds a sensitive database/admin port on all interfaces.",
                        "remediation": "Bind explicitly to loopback (e.g. '127.0.0.1:5432:5432').",
                    }
                )
            continue

        if in_env_indent is not None:
            k_name = ""
            v_raw = ""
            if stripped.startswith("-"):
                item = _unquote(stripped[1:].strip())
                if "=" in item:
                    k_name, v_raw = item.split("=", 1)
            elif ":" in stripped:
                k_name, v_raw = stripped.split(":", 1)
            k_name = k_name.strip()
            v_clean = _unquote(v_raw)
            if k_name and not _is_safe_placeholder(v_clean) and (_is_secret_key_name(k_name) or _contains_known_secret_value(v_clean)):
                findings.append(
                    {
                        "ruleId": "ZC-CMP-005",
                        "severity": "error",
                        "file": rel_path,
                        "line": line_no,
                        "title": "Plaintext secret in Docker Compose environment",
                        "message": f"Environment variable '{k_name}' contains a hardcoded secret ({mask_secret_value(v_clean)}).",
                        "remediation": "Use variable pass-through ('KEY') or Docker secrets instead of literals.",
                    }
                )
            continue

        if ":" not in stripped:
            continue
        key, val = stripped.split(":", 1)
        key = key.strip().lstrip("- ").strip().lower()
        val_s = _unquote(val).strip()

        if key == "privileged" and val_s.lower() == "true":
            findings.append(
                {
                    "ruleId": "ZC-CMP-001",
                    "severity": "error",
                    "file": rel_path,
                    "line": line_no,
                    "title": "Privileged container enabled",
                    "message": "Service sets 'privileged: true', disabling container isolation.",
                    "remediation": "Remove 'privileged: true' and grant only minimal cap_add capabilities.",
                }
            )
        elif key in ("network_mode", "pid", "ipc") and val_s.lower() == "host":
            findings.append(
                {
                    "ruleId": "ZC-CMP-003",
                    "severity": "error",
                    "file": rel_path,
                    "line": line_no,
                    "title": f"Host namespace shared ({key}: host)",
                    "message": f"Service shares host namespace via '{key}: host'.",
                    "remediation": "Use isolated bridge networks and default container namespaces.",
                }
            )
        elif key == "volumes":
            if val_s and ("docker.sock" in val_s.lower() or "docker_engine" in val_s.lower()):
                findings.append(
                    {
                        "ruleId": "ZC-CMP-002",
                        "severity": "error",
                        "file": rel_path,
                        "line": line_no,
                        "title": "Docker socket mounted into container",
                        "message": "Mounting docker.sock grants host-equivalent root privileges.",
                        "remediation": "Remove docker.sock mount or isolate via a scoped socket proxy.",
                    }
                )
            elif not val_s:
                in_volumes_indent = indent
        elif key == "ports":
            if val_s.startswith("[") and val_s.endswith("]"):
                for item in val_s[1:-1].split(","):
                    bad = _check_compose_port(item.strip())
                    if bad:
                        findings.append(
                            {
                                "ruleId": "ZC-CMP-004",
                                "severity": "error",
                                "file": rel_path,
                                "line": line_no,
                                "title": "Sensitive service port exposed on 0.0.0.0",
                                "message": f"Port mapping '{bad}' binds a sensitive database/admin port on all interfaces.",
                                "remediation": "Bind explicitly to loopback (e.g. '127.0.0.1:5432:5432').",
                            }
                        )
            elif not val_s:
                in_ports_indent = indent
        elif key == "environment":
            if not val_s:
                in_env_indent = indent
        elif key == "image" and val_s and not val_s.startswith("$"):
            has_digest = bool(DIGEST64_RE.search(val_s))
            if val_s.lower().endswith(":latest") or (not has_digest and not _has_image_tag(val_s)):
                findings.append(
                    {
                        "ruleId": "ZC-CMP-006",
                        "severity": "warning",
                        "file": rel_path,
                        "line": line_no,
                        "title": "Floating or untagged Compose image",
                        "message": f"Image '{val_s}' uses ':latest' or omits an explicit version/digest.",
                        "remediation": "Pin image to an explicit version tag or immutable @sha256 digest.",
                    }
                )


def _scan_gha(content: str, rel_path: str, kind: str, *, require_sha: bool, findings: list[dict[str, Any]]) -> None:
    lines = content.splitlines()
    is_workflow = kind == "gha_workflow"
    has_permissions = False
    has_pr_target = "pull_request_target" in content
    in_run_block_indent: int | None = None
    checkout_step_line: int | None = None
    checkout_step_indent: int | None = None
    checkout_has_persist_false = False
    checkout_uses_untrusted_ref = False

    def flush_checkout() -> None:
        nonlocal checkout_step_line, checkout_step_indent, checkout_has_persist_false, checkout_uses_untrusted_ref
        if checkout_step_line is not None:
            if not checkout_has_persist_false:
                findings.append(
                    {
                        "ruleId": "ZC-GHA-006",
                        "severity": "warning",
                        "file": rel_path,
                        "line": checkout_step_line,
                        "title": "actions/checkout persists credentials by default",
                        "message": "actions/checkout does not set 'persist-credentials: false'.",
                        "remediation": "Add 'with: persist-credentials: false' to actions/checkout.",
                    }
                )
            if has_pr_target and checkout_uses_untrusted_ref:
                findings.append(
                    {
                        "ruleId": "ZC-GHA-002",
                        "severity": "error",
                        "file": rel_path,
                        "line": checkout_step_line,
                        "title": "pull_request_target with untrusted PR head checkout",
                        "message": "Checking out untrusted PR head code under pull_request_target enables repository takeover.",
                        "remediation": "Use pull_request trigger or avoid checking out untrusted PR head refs.",
                    }
                )
        checkout_step_line = None
        checkout_step_indent = None
        checkout_has_persist_false = False
        checkout_uses_untrusted_ref = False

    for idx, raw_line in enumerate(lines):
        line_no = idx + 1
        clean = _strip_yaml_comment(raw_line)
        stripped = clean.strip()
        if not stripped:
            continue
        indent = len(clean) - len(clean.lstrip(" "))

        if in_run_block_indent is not None:
            if indent > in_run_block_indent:
                untrusted = _find_untrusted_gha_expr(stripped)
                if untrusted:
                    findings.append(
                        {
                            "ruleId": "ZC-GHA-003",
                            "severity": "error",
                            "file": rel_path,
                            "line": line_no,
                            "title": "Untrusted expression interpolated in run: script (CWE-78)",
                            "message": f"Untrusted GitHub context '{untrusted}' interpolated directly into shell command.",
                            "remediation": "Pass expression via step env: variable and quote \"$VAR\" in shell.",
                        }
                    )
                if _has_pipe_to_shell(stripped):
                    findings.append(
                        {
                            "ruleId": "ZC-GHA-010",
                            "severity": "error",
                            "file": rel_path,
                            "line": line_no,
                            "title": "Remote script piped directly to shell in workflow run:",
                            "message": "curl/wget piped directly into shell inside GitHub Actions step.",
                            "remediation": "Download artifact and verify SHA-256 checksum before executing.",
                        }
                    )
                continue
            in_run_block_indent = None

        if checkout_step_line is not None:
            if stripped.startswith("-") and indent <= (checkout_step_indent or 0):
                flush_checkout()
            elif indent < (checkout_step_indent or 0):
                flush_checkout()
            else:
                low_s = stripped.lower()
                if low_s.startswith("persist-credentials:") and "false" in low_s:
                    checkout_has_persist_false = True
                if low_s.startswith("ref:") and (
                    "pull_request.head" in low_s or "github.head_ref" in low_s
                ):
                    checkout_uses_untrusted_ref = True

        low = stripped.lower()
        key_part = stripped.lstrip("- ").strip()
        if ":" not in key_part:
            continue
        k, v = key_part.split(":", 1)
        k_low = k.strip().lower()
        v_clean = _unquote(v).strip()

        if k_low == "permissions":
            has_permissions = True
            if v_clean.lower() == "write-all":
                findings.append(
                    {
                        "ruleId": "ZC-GHA-004",
                        "severity": "error",
                        "file": rel_path,
                        "line": line_no,
                        "title": "Workflow grants permissions: write-all",
                        "message": "Broad 'permissions: write-all' violates least privilege.",
                        "remediation": "Restrict permissions explicitly (e.g. 'permissions: { contents: read }').",
                    }
                )
        elif k_low == "secrets" and v_clean.lower() == "inherit":
            findings.append(
                {
                    "ruleId": "ZC-GHA-005",
                    "severity": "error",
                    "file": rel_path,
                    "line": line_no,
                    "title": "Reusable workflow inherits all repository secrets",
                    "message": "'secrets: inherit' forwards every repository/org secret to the called workflow.",
                    "remediation": "Pass only explicitly required secrets by name.",
                }
            )
        elif k_low == "uses" and v_clean:
            if v_clean.lower().startswith("actions/checkout@"):
                flush_checkout()
                checkout_step_line = line_no
                checkout_step_indent = indent
            if not v_clean.startswith("./") and not v_clean.lower().startswith("docker://"):
                if "@" in v_clean:
                    ref = v_clean.rsplit("@", 1)[1].strip()
                    if require_sha and not SHA40_RE.match(ref):
                        findings.append(
                            {
                                "ruleId": "ZC-GHA-001",
                                "severity": "error",
                                "file": rel_path,
                                "line": line_no,
                                "title": "Third-party GitHub Action not pinned to full 40-char commit SHA",
                                "message": f"Action '{v_clean}' uses mutable ref '@{ref}' instead of a 40-hex commit SHA.",
                                "remediation": "Pin the action to its immutable 40-character commit SHA.",
                            }
                        )
        elif k_low == "image" and v_clean and not v_clean.startswith("$"):
            if not DIGEST64_RE.search(v_clean):
                findings.append(
                    {
                        "ruleId": "ZC-GHA-008",
                        "severity": "warning",
                        "file": rel_path,
                        "line": line_no,
                        "title": "Unpinned container image in GitHub Actions workflow",
                        "message": f"Container image '{v_clean}' is not pinned to a @sha256 digest.",
                        "remediation": "Pin container image with '@sha256:<64-hex-digest>'.",
                    }
                )
        elif k_low == "run":
            if v_clean in ("|", "|-", "|+", ">", ">-", ">+"):
                in_run_block_indent = indent
            elif v_clean:
                untrusted = _find_untrusted_gha_expr(v_clean)
                if untrusted:
                    findings.append(
                        {
                            "ruleId": "ZC-GHA-003",
                            "severity": "error",
                            "file": rel_path,
                            "line": line_no,
                            "title": "Untrusted expression interpolated in run: script (CWE-78)",
                            "message": f"Untrusted GitHub context '{untrusted}' interpolated directly into shell command.",
                            "remediation": "Pass expression via step env: variable and quote \"$VAR\" in shell.",
                        }
                    )
                if _has_pipe_to_shell(v_clean):
                    findings.append(
                        {
                            "ruleId": "ZC-GHA-010",
                            "severity": "error",
                            "file": rel_path,
                            "line": line_no,
                            "title": "Remote script piped directly to shell in workflow run:",
                            "message": "curl/wget piped directly into shell inside GitHub Actions step.",
                            "remediation": "Download artifact and verify SHA-256 checksum before executing.",
                        }
                    )

    flush_checkout()
    if is_workflow and not has_permissions:
        findings.append(
            {
                "ruleId": "ZC-GHA-004",
                "severity": "warning",
                "file": rel_path,
                "line": 1,
                "title": "Missing explicit top-level permissions: block",
                "message": "Workflow does not declare minimal least-privilege 'permissions:'.",
                "remediation": "Add 'permissions: { contents: read }' at workflow or job level.",
            }
        )


def audit_ci_workspace_local(
    root_dir: str | Path = ".",
    *,
    require_sha: bool = True,
    max_files: int = 0,
) -> dict[str, Any]:
    """Run 100% offline ZeroCI-compatible security audit across a workspace directory."""
    target_path = Path(root_dir)
    if not target_path.exists() or not target_path.is_dir():
        raise FileNotFoundError(f"Workspace directory not found: {target_path}")

    root_real, files, skipped = discover_targets(target_path, max_files=max_files)
    findings: list[dict[str, Any]] = []
    file_hashes: list[dict[str, Any]] = []

    for item in files:
        fpath: Path = item["fullPath"]
        rel_path: str = item["relPath"]
        kind: str = item["kind"]
        try:
            raw_bytes = fpath.read_bytes()
        except OSError:
            skipped.append({"relPath": rel_path, "reason": "read_error"})
            continue
        sha = hashlib.sha256(raw_bytes).hexdigest()
        file_hashes.append({"file": rel_path, "kind": kind, "bytes": len(raw_bytes), "sha256": sha})
        text = raw_bytes.decode("utf-8", errors="replace")

        if kind in ("gha_workflow", "gha_action"):
            _scan_gha(text, rel_path, kind, require_sha=require_sha, findings=findings)
        elif kind == "dockerfile":
            _scan_dockerfile(text, rel_path, findings)
        elif kind == "compose":
            _scan_compose(text, rel_path, findings)

    errors = sum(1 for f in findings if f["severity"] == "error")
    warnings = sum(1 for f in findings if f["severity"] == "warning")
    info = sum(1 for f in findings if f["severity"] == "info")
    files_scanned = len(file_hashes)

    if files_scanned == 0:
        status = "no_supported_files"
        score: int | None = None
    else:
        status = "ok"
        score = max(0, 100 - errors * 15 - warnings * 5 - info * 1)

    return {
        "tool": "liebreich-zeroci-local",
        "zeroEgress": True,
        "rootName": root_real.name,
        "productUrl": ZEROCI_PRODUCT_URL,
        "repositoryUrl": ZEROCI_REPO_URL,
        "summary": {
            "status": status,
            "score": score,
            "filesScanned": files_scanned,
            "filesSkipped": len(skipped),
            "errors": errors,
            "warnings": warnings,
            "info": info,
            "supportedTargets": SUPPORTED_TARGETS_LABEL,
        },
        "fileHashes": file_hashes,
        "skipped": skipped,
        "findings": findings,
    }


def should_fail_zeroci(report: dict[str, Any], fail_on: str = "error") -> bool:
    """Return True if findings meet or exceed the configured fail_on threshold."""
    s = report["summary"]
    lvl = fail_on.strip().lower()
    if lvl == "none":
        return False
    if lvl == "error":
        return int(s["errors"]) > 0
    if lvl == "warning":
        return (int(s["errors"]) + int(s["warnings"])) > 0
    if lvl == "info":
        return (int(s["errors"]) + int(s["warnings"]) + int(s["info"])) > 0
    raise ValueError(f"Invalid fail_on value: {fail_on!r}")


def build_zeroci_sarif(report: dict[str, Any]) -> dict[str, Any]:
    """Export a ZeroCI local audit report as standard SARIF 2.1.0."""
    rules_map: dict[str, dict[str, Any]] = {}
    sarif_results: list[dict[str, Any]] = []
    for f in report.get("findings") or []:
        rid = str(f["ruleId"])
        if rid not in rules_map:
            rules_map[rid] = {
                "id": rid,
                "shortDescription": {"text": f"{rid}: {f['title']}"},
                "helpUri": ZEROCI_PRODUCT_URL,
                "help": {"text": str(f.get("remediation") or "")},
            }
        lvl = "error" if f["severity"] == "error" else ("warning" if f["severity"] == "warning" else "note")
        sarif_results.append(
            {
                "ruleId": rid,
                "level": lvl,
                "message": {"text": f"{f['message']} Remediation: {f['remediation']}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": str(f["file"]).replace("\\", "/")},
                            "region": {"startLine": max(1, int(f.get("line") or 1))},
                        }
                    }
                ],
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Liebreich ZeroCI Local Auditor",
                        "informationUri": ZEROCI_PRODUCT_URL,
                        "version": "1.3.0",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": sarif_results,
            }
        ],
    }
