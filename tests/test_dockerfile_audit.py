"""Tests for dockerfile-audit Dockerfile, compose and CLI checks."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from dockerfile_audit import __version__
from dockerfile_audit.audit import (
    AuditError,
    audit_compose,
    audit_dockerfile,
    audit_file,
    detect_kind,
    literal_secret,
    looks_secret_key,
    parse_compose,
    parse_dockerfile,
)
from dockerfile_audit.cli import main


def codes(findings: list) -> list[str]:
    return [finding.code for finding in findings]


def test_root_user_missing_is_high() -> None:
    findings = audit_dockerfile("FROM ubuntu:22.04\nRUN echo hi\n")
    assert codes(findings) == ["root_user"]
    assert findings[0].severity == "high"
    assert findings[0].line == 1
    assert "no USER instruction" in findings[0].message


@pytest.mark.parametrize("value", ["root", "0", "0:0", "root:root", '"root"', "ROOT"])
def test_root_user_explicit_values(value: str) -> None:
    findings = audit_dockerfile(f"FROM ubuntu:22.04\nUSER {value}\n")
    assert codes(findings) == ["root_user"]
    assert f"runs as root ({value.strip()})" in findings[0].message


@pytest.mark.parametrize("value", ["app", "1000", "1000:1000", "nobody:nogroup", "${APP_USER}"])
def test_non_root_user_values(value: str) -> None:
    assert audit_dockerfile(f"FROM ubuntu:22.04\nUSER {value}\n") == []


def test_multistage_uses_final_stage_user() -> None:
    builder_root = "FROM ubuntu:22.04 AS build\nUSER root\nFROM ubuntu:22.04\nUSER app\n"
    assert audit_dockerfile(builder_root) == []
    runtime_root = "FROM ubuntu:22.04 AS build\nUSER app\nFROM ubuntu:22.04\nUSER root\n"
    assert codes(audit_dockerfile(runtime_root)) == ["root_user"]
    inherited = "FROM ubuntu:22.04 AS build\nUSER app\nFROM build\n"
    assert audit_dockerfile(inherited) == []
    inherited_root = "FROM ubuntu:22.04 AS build\nUSER root\nFROM build\n"
    assert codes(audit_dockerfile(inherited_root)) == ["root_user"]


def test_floating_tags() -> None:
    for base in ("ubuntu", "ubuntu:latest", "ubuntu:", "registry:5000/app"):
        findings = audit_dockerfile(f"FROM {base}\nUSER app\n")
        assert codes(findings) == ["floating_tag"], base
        assert findings[0].severity == "medium"
        assert "not pinned" in findings[0].message
    for base in (
        "ubuntu:22.04",
        "ubuntu:24.04",
        "registry:5000/app:1.2",
        "scratch",
        "SCRATCH",
        "ubuntu@sha256:abcdef",
        "$BASE_IMAGE",
        "--platform=linux/amd64 alpine:3.19",
        "ubuntu:22.04 AS build",
        "ubuntu:22.04",
    ):
        assert audit_dockerfile(f"FROM {base}\nUSER app\n") == [], base


def test_from_stage_alias_is_not_checked_as_image() -> None:
    text = "FROM ubuntu:22.04 AS builder\nRUN make\nFROM builder\nUSER app\n"
    assert audit_dockerfile(text) == []


def test_from_without_image_and_empty_dockerfile() -> None:
    assert audit_dockerfile("") == []
    findings = audit_dockerfile("FROM\n")
    assert codes(findings) == ["root_user"]


def test_secret_in_env_and_arg() -> None:
    text = (
        "FROM ubuntu:22.04\n"
        "USER app\n"
        "ENV DB_PASSWORD=hunter2\n"
        'ENV API_KEY "abc"\n'
        "ENV MYSQL_PASSWORD legacy value\n"
        "ARG API_TOKEN=abc123\n"
        "ARG PASSWORD\n"
    )
    findings = audit_dockerfile(text)
    assert codes(findings) == ["secret_in_env"] * 4
    assert [finding.line for finding in findings] == [3, 4, 5, 6]
    assert all(finding.severity == "high" for finding in findings)
    assert "ENV sets DB_PASSWORD to a literal value" in findings[0].message
    assert "ENV sets API_KEY to a literal value" in findings[1].message
    assert "ENV sets MYSQL_PASSWORD to a literal value" in findings[2].message
    assert "ARG sets API_TOKEN to a literal value" in findings[3].message


def test_env_not_flagged_for_variables_files_or_other_names() -> None:
    text = (
        "FROM ubuntu:22.04\n"
        "USER app\n"
        "ENV DB_PASSWORD=${DB_PASSWORD}\n"
        'ENV API_KEY="$SECRET"\n'
        "ENV SECRET_FILE=/run/secrets/secret\n"
        "ENV APP_ENV=production\n"
        "ENV EMPTY_TOKEN=\n"
        "ARG TOKEN\n"
        "ARG BUILD_TOKEN=$TOKEN\n"
    )
    assert audit_dockerfile(text) == []


def test_multiple_env_pairs_and_quoted_values() -> None:
    text = "FROM ubuntu:22.04\nUSER app\nENV APP_ENV=prod DB_PASSWORD='a b' OK=1\n"
    findings = audit_dockerfile(text)
    assert codes(findings) == ["secret_in_env"]
    assert "DB_PASSWORD" in findings[0].message


def test_env_with_unterminated_quote_falls_back() -> None:
    text = 'FROM ubuntu:22.04\nUSER app\nENV DB_PASSWORD="oops\n'
    findings = audit_dockerfile(text)
    assert codes(findings) == ["secret_in_env"]


def test_arg_without_default_ignored() -> None:
    assert (
        audit_dockerfile('FROM ubuntu:22.04\nUSER app\nARG SECRET\nENV NONE=1\nENV TOKEN=""\n')
        == []
    )


def test_helpers_literal_secret_and_key_names() -> None:
    assert looks_secret_key("DB_PASSWORD") is True
    assert looks_secret_key("aws_access_key") is True
    assert looks_secret_key("SECRET_FILE") is False
    assert looks_secret_key("APP_ENV") is False
    assert literal_secret("hunter2") is True
    assert literal_secret("  ") is False
    assert literal_secret("${X}") is False
    assert literal_secret("$X") is False


def test_continuations_comments_and_case() -> None:
    text = (
        "# syntax=docker/dockerfile:1\n"
        "from \\\n"
        "# a comment inside continuation\n"
        "  ubuntu:22.04\n"
        "user app\n"
        "\n"
        "ENV API_TOKEN=abc \\\n"
        "    EXTRA=1\n"
    )
    instructions = parse_dockerfile(text)
    assert [instruction.keyword for instruction in instructions] == ["FROM", "USER", "ENV"]
    assert instructions[0].value == "ubuntu:22.04"
    assert instructions[0].line == 2
    findings = audit_dockerfile(text)
    assert codes(findings) == ["secret_in_env"]
    assert findings[0].line == 7


def test_secret_before_any_from() -> None:
    findings = audit_dockerfile("ENV API_KEY=abc\n")
    assert codes(findings) == ["secret_in_env"]


def test_compose_full_example() -> None:
    text = """
services:
  web:
    image: nginx:1.25
    privileged: true
    network_mode: host
    pid: host
    cap_add:
      - ALL
      - NET_ADMIN
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - /etc:/host-etc:ro
      - /data:/data
      - data:/var/lib/data
      - /anonymous
    environment:
      DB_PASSWORD: hunter2
      API_TOKEN: ${API_TOKEN}
      APP_ENV: prod
  worker:
    image: app:1.0
    user: root
    ipc: host
    cap_add:
      - SYS_ADMIN
    environment:
      - SECRET_KEY=abc
      - SAFE=${SAFE}
"""
    findings = audit_compose(text)
    assert sorted(codes(findings)) == sorted(
        [
            "privileged",
            "host_network",
            "host_namespace",
            "docker_socket_mount",
            "sensitive_host_mount",
            "dangerous_capability",
            "secret_in_env",
            "root_user",
            "host_namespace",
            "dangerous_capability",
            "secret_in_env",
        ]
    )
    assert all(finding.file == "docker-compose.yml" for finding in findings)
    assert all(finding.line is None for finding in findings)
    privileged = [f for f in findings if f.code == "privileged"][0]
    assert privileged.severity == "critical"
    assert privileged.message == "service web runs privileged"
    socket = [f for f in findings if f.code == "docker_socket_mount"][0]
    assert socket.severity == "critical"
    assert "docker.sock" in socket.message
    etc = [f for f in findings if f.code == "sensitive_host_mount"][0]
    assert "/etc:/host-etc:ro" in etc.message
    assert etc.severity == "high"
    assert [f.severity for f in findings if f.code == "root_user"] == ["medium"]
    caps = [f.message for f in findings if f.code == "dangerous_capability"]
    assert caps[0] == "service web adds dangerous capabilities: ALL"
    assert caps[1] == "service worker adds dangerous capabilities: SYS_ADMIN"


def test_compose_root_and_sensitive_paths() -> None:
    text = """
services:
  app:
    image: app:1
    user: "0:0"
    volumes:
      - /:/host
      - /home/user:/home
      - /etcetera:/ok
      - ./local:/data
      - /run/docker.sock:/sock
"""
    findings = audit_compose(text)
    assert sorted(codes(findings)) == [
        "docker_socket_mount",
        "root_user",
        "sensitive_host_mount",
        "sensitive_host_mount",
    ]
    sources = [f.message for f in findings if f.code == "sensitive_host_mount"]
    assert len(sources) == 2


def test_compose_clean_service_and_user_variants() -> None:
    text = """
services:
  app:
    image: app:1.0
    user: app
    privileged: false
    network_mode: bridge
    pid: "123"
    cap_add:
      - NET_ADMIN
    volumes:
      - data:/data
      - /data:/data:ro
    environment:
      APP_ENV: prod
      DB_PASSWORD: ${DB_PASSWORD}
      SECRET_FILE: /run/secrets/db
"""
    assert audit_compose(text) == []


def test_compose_quoted_booleans_and_inline_comments() -> None:
    text = """
services:
  app:
    privileged: "true" # quoted string
    network_mode: "host"
    volumes:
      - "/etc:/host:ro" # inline comment
"""
    findings = audit_compose(text)
    assert sorted(codes(findings)) == [
        "host_network",
        "privileged",
        "sensitive_host_mount",
    ]


def test_compose_null_items_and_inline_values() -> None:
    text = (
        "version: '3'\nservices:\n  app:\n    image: app:1\n"
        "    environment:\n      TOKEN:\n    volumes:\n      -\n"
    )
    parsed = parse_compose(text)
    assert parsed["version"] == "3"
    services = parsed["services"]
    assert isinstance(services, dict)
    app = services["app"]
    assert isinstance(app, dict)
    assert app["environment"] == {"TOKEN": None}
    assert app["volumes"] == [None]
    assert (
        audit_compose("services:\n  app:\n    image: app:1\n    environment:\n      TOKEN:\n") == []
    )


def test_compose_parse_errors() -> None:
    with pytest.raises(AuditError, match="tabs are not supported"):
        parse_compose("services:\n\tapp:\n\t\timage: app:1\n")
    with pytest.raises(AuditError, match="empty compose file"):
        parse_compose("# only a comment\n\n")
    with pytest.raises(AuditError, match="expected indentation 0"):
        parse_compose("  services:\n    app: x\n")
    with pytest.raises(AuditError, match="unexpected indentation"):
        parse_compose("services:\n  app:\n    image: app:1\n   bad: x\n")
    with pytest.raises(AuditError, match="expected 'key: value'"):
        parse_compose("services:\n  justtext\n")
    with pytest.raises(AuditError, match="empty key"):
        parse_compose("services:\n  : value\n")
    with pytest.raises(AuditError, match="expected a mapping key"):
        parse_compose("services:\n  app:\n    image: app:1\n    - bad\n")
    with pytest.raises(AuditError, match="top level must be a mapping"):
        parse_compose("- a\n- b\n")
    with pytest.raises(AuditError, match="expected a list item"):
        parse_compose("services:\n  app:\n    volumes:\n      - /data\n      key: value\n")
    with pytest.raises(AuditError, match="mapping items inside lists are not supported"):
        parse_compose("services:\n  app:\n    environment:\n      - KEY: value\n")
    with pytest.raises(AuditError, match="nested content inside list items is not supported"):
        parse_compose("services:\n  app:\n    volumes:\n      - /data\n        extra\n")


def test_compose_requires_services_mapping() -> None:
    with pytest.raises(AuditError, match="no services mapping"):
        audit_compose("version: '3'\n")
    with pytest.raises(AuditError, match="no services mapping"):
        audit_compose("services:\n")
    with pytest.raises(AuditError, match="no services mapping"):
        audit_compose("services:\n  - app\n")
    with pytest.raises(AuditError, match="must be a mapping"):
        audit_compose("services:\n  app: text\n")


def test_detect_kind() -> None:
    assert detect_kind("Dockerfile", "") == "dockerfile"
    assert detect_kind("app.dockerfile", "") == "dockerfile"
    assert detect_kind("docker-compose.yml", "") == "compose"
    assert detect_kind("compose.override.yaml", "") == "compose"
    assert detect_kind("unknown.yml", "services:\n  app:\n    image: app:1\n") == "compose"
    assert detect_kind("build.txt", "FROM ubuntu:22.04\n") == "dockerfile"
    with pytest.raises(AuditError, match="cannot detect file type"):
        detect_kind("notes.txt", "hello world\n")


def test_audit_file_auto_override_and_errors(tmp_path: Path) -> None:
    dockerfile = tmp_path / "build.txt"
    dockerfile.write_text("FROM ubuntu:latest\n", encoding="utf-8")
    assert codes(audit_file(str(dockerfile))) == ["root_user", "floating_tag"]
    assert codes(audit_file(str(dockerfile), "dockerfile")) == ["root_user", "floating_tag"]
    with pytest.raises(AuditError, match="unknown file type"):
        audit_file(str(dockerfile), "bogus")
    compose = tmp_path / "stack.txt"
    compose.write_text("services:\n  app:\n    privileged: true\n", encoding="utf-8")
    assert codes(audit_file(str(compose))) == ["privileged"]
    with pytest.raises(AuditError, match="cannot read"):
        audit_file(str(tmp_path / "missing.txt"))
    binary = tmp_path / "binary.txt"
    binary.write_bytes(b"\xff\xfe\x00")
    with pytest.raises(AuditError, match="cannot read"):
        audit_file(str(binary))


def test_cli_text_and_json_output(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    dockerfile = tmp_path / "Dockerfile"
    dockerfile.write_text("FROM ubuntu:latest\nENV DB_PASSWORD=hunter2\n", encoding="utf-8")
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        "services:\n  app:\n    image: app:1\n    privileged: true\n", encoding="utf-8"
    )
    assert main([str(dockerfile), str(compose)]) == 1
    out = capsys.readouterr().out
    assert "Findings:" in out
    assert f"  [critical] privileged {compose}: service app runs privileged" in out
    assert (
        f"  [high] root_user {dockerfile}:1: final stage has no USER instruction; "
        "it runs as root" in out
    )
    assert f"  [high] secret_in_env {dockerfile}:2: ENV sets DB_PASSWORD to a literal value" in out
    assert f"  [medium] floating_tag {dockerfile}:1:" in out
    assert "Summary: 1 critical, 2 high, 1 medium, 0 low - 4 finding(s)" in out
    assert main([str(dockerfile), "--format", "json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["schema_version"] == 1
    assert payload["findings"][0] == {
        "code": "root_user",
        "severity": "high",
        "file": str(dockerfile),
        "line": 1,
        "message": "final stage has no USER instruction; it runs as root",
    }
    assert payload["summary"]["total"] == 3


def test_cli_clean_and_errors(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    clean = tmp_path / "Dockerfile"
    clean.write_text("FROM ubuntu:22.04\nUSER app\n", encoding="utf-8")
    assert main([str(clean)]) == 0
    assert capsys.readouterr().out.strip() == "No findings."
    bad = tmp_path / "notes.bad"
    bad.write_text("hello world\n", encoding="utf-8")
    with pytest.raises(AuditError, match="cannot detect file type"):
        audit_file(str(bad))
    unknown = tmp_path / "unknown.txt"
    unknown.write_text("hello\n", encoding="utf-8")
    assert main([str(unknown)]) == 2
    assert "cannot detect file type" in capsys.readouterr().err
    assert main([str(tmp_path / "missing")]) == 2
    assert "cannot read" in capsys.readouterr().err
    bad_compose = tmp_path / "docker-compose.yml"
    bad_compose.write_text("services:\n\tapp:\n", encoding="utf-8")
    assert main([str(bad_compose)]) == 2
    assert "tabs are not supported" in capsys.readouterr().err


def test_cli_type_override_and_version(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    compose = tmp_path / "notes.txt"
    compose.write_text("services:\n  app:\n    network_mode: host\n", encoding="utf-8")
    assert main([str(compose), "--type", "compose"]) == 1
    assert "host_network" in capsys.readouterr().out
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])
    assert excinfo.value.code == 0
    assert __version__ == "0.1.0"
    assert "dockerfile-audit 0.1.0" in capsys.readouterr().out


def test_module_entry_point() -> None:
    root = Path(__file__).resolve().parent.parent
    env = {**os.environ, "PYTHONPATH": str(root / "src")}
    completed = subprocess.run(
        [sys.executable, "-m", "dockerfile_audit", "--version"],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert completed.returncode == 0
    assert "dockerfile-audit 0.1.0" in completed.stdout
