"""Audit Dockerfiles and docker-compose files for risky settings."""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass
from pathlib import Path

SEVERITIES = ("critical", "high", "medium", "low")
SEVERITY_RANK = {name: rank for rank, name in enumerate(SEVERITIES)}
SECRET_KEY_RE = re.compile(
    r"password|passwd|secret|token|api[_-]?key|private[_-]?key|access[_-]?key|credential",
    re.IGNORECASE,
)
SENSITIVE_PATHS = (
    "/",
    "/etc",
    "/root",
    "/home",
    "/proc",
    "/sys",
    "/dev",
    "/boot",
    "/var/run",
    "/run",
)
DANGEROUS_CAPS = ("ALL", "SYS_ADMIN")


class AuditError(ValueError):
    """The input cannot be read or parsed as a supported file."""


@dataclass(frozen=True)
class Finding:
    code: str
    severity: str
    file: str
    line: int | None
    message: str

    def location(self) -> str:
        return f"{self.file}:{self.line}" if self.line is not None else self.file

    def to_dict(self) -> dict[str, object]:
        return {
            "code": self.code,
            "severity": self.severity,
            "file": self.file,
            "line": self.line,
            "message": self.message,
        }


@dataclass(frozen=True)
class Instruction:
    keyword: str
    value: str
    line: int


def parse_dockerfile(text: str) -> list[Instruction]:
    """Split a Dockerfile into instructions, joining continuation lines."""
    lines = text.splitlines()
    instructions: list[Instruction] = []
    index = 0
    while index < len(lines):
        raw = lines[index].rstrip()
        line_number = index + 1
        index += 1
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        combined = raw
        while combined.rstrip().endswith("\\"):
            combined = combined.rstrip()[:-1]
            while index < len(lines) and lines[index].strip().startswith("#"):
                index += 1
            if index >= len(lines):
                break
            combined = combined.rstrip() + " " + lines[index].strip()
            index += 1
        combined = combined.strip()
        if not combined:
            continue
        parts = combined.split(None, 1)
        keyword = parts[0].upper()
        value = parts[1].strip() if len(parts) > 1 else ""
        instructions.append(Instruction(keyword=keyword, value=value, line=line_number))
    return instructions


def looks_secret_key(key: str) -> bool:
    """True for environment or argument names that usually hold a secret."""
    if key.upper().endswith("_FILE"):
        return False
    return SECRET_KEY_RE.search(key) is not None


def literal_secret(value: str) -> bool:
    """True when a value is a literal, not a variable reference or empty."""
    text = value.strip()
    return bool(text) and not text.startswith("$")


def _parse_from(value: str) -> tuple[str, str | None]:
    tokens = value.split()
    while tokens and tokens[0].startswith("--"):
        tokens.pop(0)
    if not tokens:
        return "", None
    image = tokens[0]
    alias = tokens[2] if len(tokens) >= 3 and tokens[1].upper() == "AS" else None
    return image, alias


def _is_floating(image: str) -> bool:
    if image.lower() == "scratch" or "@" in image or "$" in image:
        return False
    last = image.rsplit("/", 1)[-1]
    if ":" not in last:
        return True
    tag = last.split(":", 1)[1].lower()
    return tag in ("", "latest")


def _is_root_user(value: str) -> bool:
    user = value.strip().strip("\"'").split(":", 1)[0].strip().lower()
    return user in ("", "root", "0")


def _secret_assignment(keyword: str, value: str) -> tuple[str, str] | None:
    try:
        tokens = shlex.split(value, posix=True)
    except ValueError:
        tokens = value.split()
    if not tokens:
        return None
    pairs: list[tuple[str, str]] = []
    if keyword == "ENV":
        if all("=" in token for token in tokens):
            for token in tokens:
                key, _, val = token.partition("=")
                pairs.append((key, val))
        else:
            pairs.append((tokens[0], " ".join(tokens[1:])))
    else:
        token = tokens[0]
        if "=" not in token:
            return None
        key, _, val = token.partition("=")
        pairs.append((key, val))
    for key, val in pairs:
        if looks_secret_key(key) and literal_secret(val):
            return key, val
    return None


def audit_dockerfile(text: str, filename: str = "Dockerfile") -> list[Finding]:
    """Check one Dockerfile for root user, floating tags and secrets in ENV/ARG."""
    instructions = parse_dockerfile(text)
    findings: list[Finding] = []
    stages: set[str] = set()
    stage_users: dict[str, str | None] = {}
    current_alias: str | None = None
    final_from: Instruction | None = None
    final_user: str | None = None
    for instruction in instructions:
        if instruction.keyword == "FROM":
            image, alias = _parse_from(instruction.value)
            final_from = instruction
            final_user = stage_users.get(image.lower())
            current_alias = None
            if image and image.lower() not in stages and _is_floating(image):
                findings.append(
                    Finding(
                        "floating_tag",
                        "medium",
                        filename,
                        instruction.line,
                        f"base image {image!r} is not pinned to a digest or fixed tag",
                    )
                )
            if alias:
                current_alias = alias.lower()
                stages.add(current_alias)
                stage_users[current_alias] = final_user
        elif instruction.keyword == "USER":
            final_user = instruction.value
            if current_alias is not None:
                stage_users[current_alias] = final_user
        elif instruction.keyword in ("ENV", "ARG"):
            assignment = _secret_assignment(instruction.keyword, instruction.value)
            if assignment is not None:
                key, _ = assignment
                findings.append(
                    Finding(
                        "secret_in_env",
                        "high",
                        filename,
                        instruction.line,
                        f"{instruction.keyword} sets {key} to a literal value",
                    )
                )
    if final_from is not None:
        if final_user is None:
            findings.append(
                Finding(
                    "root_user",
                    "high",
                    filename,
                    final_from.line,
                    "final stage has no USER instruction; it runs as root",
                )
            )
        elif _is_root_user(final_user):
            findings.append(
                Finding(
                    "root_user",
                    "high",
                    filename,
                    final_from.line,
                    f"final stage runs as root ({final_user.strip()})",
                )
            )
    return findings


def _strip_comment(raw: str) -> str:
    quote: str | None = None
    kept: list[str] = []
    for position, char in enumerate(raw):
        if quote is not None:
            kept.append(char)
            if char == quote:
                quote = None
        elif char in ("'", '"'):
            quote = char
            kept.append(char)
        elif char == "#" and (position == 0 or raw[position - 1].isspace()):
            break
        else:
            kept.append(char)
    return "".join(kept).rstrip()


def _parse_scalar(value: str) -> object:
    text = value.strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in ("'", '"'):
        return text[1:-1]
    lowered = text.lower()
    if lowered == "true":
        return True
    if lowered == "false":
        return False
    if lowered in ("null", "~", ""):
        return None
    return text


def _tokenize_compose(text: str) -> list[tuple[int, str, int]]:
    entries: list[tuple[int, str, int]] = []
    for number, raw in enumerate(text.splitlines(), 1):
        left = raw.lstrip(" ")
        if left.startswith("\t"):
            raise AuditError(f"line {number}: tabs are not supported for indentation")
        cleaned = _strip_comment(raw)
        if not cleaned.strip():
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        entries.append((indent, cleaned.strip(), number))
    return entries


Entry = tuple[int, str, int]


def _parse_map(entries: list[Entry], index: int, indent: int) -> tuple[dict[str, object], int]:
    result: dict[str, object] = {}
    while index < len(entries):
        current_indent, text, line = entries[index]
        if current_indent < indent:
            break
        if current_indent > indent:
            raise AuditError(f"line {line}: unexpected indentation")
        if text == "-" or text.startswith("- "):
            raise AuditError(f"line {line}: expected a mapping key")
        if ":" not in text:
            raise AuditError(f"line {line}: expected 'key: value'")
        key, _, rest = text.partition(":")
        key = key.strip()
        if not key:
            raise AuditError(f"line {line}: empty key")
        if len(key) >= 2 and key[0] == key[-1] and key[0] in ("'", '"'):
            key = key[1:-1]
        rest = rest.strip()
        index += 1
        if rest:
            result[key] = _parse_scalar(rest)
        elif index < len(entries) and entries[index][0] > indent:
            child, index = _parse_block(entries, index, entries[index][0])
            result[key] = child
        else:
            result[key] = None
    return result, index


def _parse_list(entries: list[Entry], index: int, indent: int) -> tuple[list[object], int]:
    result: list[object] = []
    while index < len(entries):
        current_indent, text, line = entries[index]
        if current_indent < indent:
            break
        if current_indent > indent:
            raise AuditError(f"line {line}: unexpected indentation")
        if not (text == "-" or text.startswith("- ")):
            raise AuditError(f"line {line}: expected a list item")
        item = text[1:].strip()
        index += 1
        if not item:
            if index < len(entries) and entries[index][0] > indent:
                child, index = _parse_block(entries, index, entries[index][0])
                result.append(child)
            else:
                result.append(None)
        elif ": " in item or item.endswith(":"):
            raise AuditError(f"line {line}: mapping items inside lists are not supported")
        else:
            result.append(_parse_scalar(item))
            if index < len(entries) and entries[index][0] > indent:
                raise AuditError(
                    f"line {entries[index][2]}: nested content inside list items is not supported"
                )
    return result, index


def _parse_block(entries: list[Entry], index: int, indent: int) -> tuple[object, int]:
    text = entries[index][1]
    if text == "-" or text.startswith("- "):
        return _parse_list(entries, index, indent)
    return _parse_map(entries, index, indent)


def parse_compose(text: str) -> dict[str, object]:
    """Parse the block-style YAML subset used by docker-compose files."""
    entries = _tokenize_compose(text)
    if not entries:
        raise AuditError("empty compose file")
    if entries[0][0] != 0:
        raise AuditError(f"line {entries[0][2]}: expected indentation 0")
    value, index = _parse_block(entries, 0, 0)
    if index != len(entries):
        raise AuditError(f"line {entries[index][2]}: invalid indentation")
    if not isinstance(value, dict):
        raise AuditError("compose top level must be a mapping")
    return value


def _truthy(value: object) -> bool:
    if value is True:
        return True
    return isinstance(value, str) and value.strip().lower() in ("true", "yes", "1")


def _volume_source(volume: str) -> str | None:
    if ":" not in volume:
        return None
    source = volume.split(":", 1)[0].strip()
    if not source.startswith("/"):
        return None
    return source.rstrip("/") or "/"


def _sensitive_host_path(source: str) -> bool:
    if source == "/":
        return True
    return any(
        prefix != "/" and (source == prefix or source.startswith(prefix + "/"))
        for prefix in SENSITIVE_PATHS
    )


def _environment_pairs(value: object) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    if isinstance(value, dict):
        for key, item in value.items():
            if isinstance(key, str) and item is not None:
                pairs.append((key.strip(), str(item).strip()))
    elif isinstance(value, list):
        for item in value:
            if isinstance(item, str) and "=" in item:
                key, _, val = item.partition("=")
                pairs.append((key.strip(), val.strip()))
    return pairs


def audit_compose(text: str, filename: str = "docker-compose.yml") -> list[Finding]:
    """Check compose services for root user, dangerous mounts and secrets."""
    data = parse_compose(text)
    services = data.get("services")
    if not isinstance(services, dict) or not services:
        raise AuditError("compose file has no services mapping")
    findings: list[Finding] = []
    for name in sorted(services):
        service = services[name]
        if not isinstance(service, dict):
            raise AuditError(f"service {name!r} must be a mapping")
        prefix = f"service {name}"
        if _truthy(service.get("privileged")):
            findings.append(
                Finding("privileged", "critical", filename, None, f"{prefix} runs privileged")
            )
        network_mode = service.get("network_mode")
        if isinstance(network_mode, str) and network_mode.strip().lower() == "host":
            findings.append(
                Finding(
                    "host_network",
                    "high",
                    filename,
                    None,
                    f"{prefix} uses host networking",
                )
            )
        for namespace in ("pid", "ipc"):
            ns_value = service.get(namespace)
            if isinstance(ns_value, str) and ns_value.strip().lower() == "host":
                findings.append(
                    Finding(
                        "host_namespace",
                        "high",
                        filename,
                        None,
                        f"{prefix} shares the host {namespace} namespace",
                    )
                )
        volumes = service.get("volumes")
        if isinstance(volumes, list):
            for volume in volumes:
                if not isinstance(volume, str):
                    continue
                source = _volume_source(volume)
                if source is None:
                    continue
                if source.endswith("/docker.sock"):
                    findings.append(
                        Finding(
                            "docker_socket_mount",
                            "critical",
                            filename,
                            None,
                            f"{prefix} mounts the host Docker socket ({volume})",
                        )
                    )
                elif _sensitive_host_path(source):
                    findings.append(
                        Finding(
                            "sensitive_host_mount",
                            "high",
                            filename,
                            None,
                            f"{prefix} mounts sensitive host path {source} ({volume})",
                        )
                    )
        user = service.get("user")
        if isinstance(user, str) and _is_root_user(user):
            findings.append(
                Finding(
                    "root_user",
                    "medium",
                    filename,
                    None,
                    f"{prefix} runs as root ({user.strip()})",
                )
            )
        cap_add = service.get("cap_add")
        if isinstance(cap_add, list):
            caps = [
                str(item).strip()
                for item in cap_add
                if isinstance(item, str) and str(item).strip().upper() in DANGEROUS_CAPS
            ]
            if caps:
                findings.append(
                    Finding(
                        "dangerous_capability",
                        "high",
                        filename,
                        None,
                        f"{prefix} adds dangerous capabilities: {', '.join(caps)}",
                    )
                )
        for key, val in _environment_pairs(service.get("environment")):
            if looks_secret_key(key) and literal_secret(val):
                findings.append(
                    Finding(
                        "secret_in_env",
                        "high",
                        filename,
                        None,
                        f"{prefix} sets {key} to a literal value",
                    )
                )
    return findings


def detect_kind(path: str, text: str) -> str:
    """Guess whether a file is a Dockerfile or a compose file."""
    name = Path(path).name.lower()
    if name.startswith("docker-compose") or name.startswith("compose."):
        return "compose"
    if name.startswith("dockerfile") or name.endswith(".dockerfile"):
        return "dockerfile"
    if re.search(r"(?m)^services:\s*$", text):
        return "compose"
    if re.search(r"(?mi)^\s*FROM\s+\S", text):
        return "dockerfile"
    raise AuditError(f"cannot detect file type of {path}; use --type")


def audit_text(text: str, kind: str, filename: str) -> list[Finding]:
    """Run the checks for an explicit kind and sort the findings."""
    if kind == "dockerfile":
        findings = audit_dockerfile(text, filename)
    elif kind == "compose":
        findings = audit_compose(text, filename)
    else:
        raise AuditError(f"unknown file type: {kind}")
    findings.sort(
        key=lambda finding: (
            SEVERITY_RANK[finding.severity],
            finding.file,
            finding.line if finding.line is not None else 0,
            finding.code,
        )
    )
    return findings


def audit_file(path: str, kind: str = "auto") -> list[Finding]:
    """Read a file, detect its type when needed and audit it."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise AuditError(f"cannot read {path}: {exc}") from exc
    chosen = detect_kind(path, text) if kind == "auto" else kind
    if chosen not in ("dockerfile", "compose"):
        raise AuditError(f"unknown file type: {chosen}")
    return audit_text(text, chosen, path)
