# dockerfile-audit

Audit Dockerfiles and docker-compose files offline: root user, floating base
image tags, secrets in `ENV`/`ARG`, privileged services, host networking,
Docker socket and sensitive host mounts, dangerous capabilities and literal
secrets in compose `environment`.

## Install

```console
$ python -m pip install -e .
$ dockerfile-audit --version
dockerfile-audit 0.1.0
```

Python 3.10 or newer. Runtime uses only the standard library. The compose
parser handles the block-style YAML used by `docker-compose.yml` (no PyYAML
dependency).

## Usage

```console
$ dockerfile-audit [--type auto|dockerfile|compose] [--format text|json] FILE ...
```

Example with the included Dockerfile and compose file:

```console
$ dockerfile-audit examples/Dockerfile examples/docker-compose.yml
Findings:
  [critical] docker_socket_mount examples/docker-compose.yml: service web mounts the host Docker socket (/var/run/docker.sock:/var/run/docker.sock)
  [critical] privileged examples/docker-compose.yml: service web runs privileged
  [high] root_user examples/Dockerfile:2: final stage has no USER instruction; it runs as root
  [high] secret_in_env examples/Dockerfile:4: ENV sets DB_PASSWORD to a literal value
  [high] host_network examples/docker-compose.yml: service web uses host networking
  [high] secret_in_env examples/docker-compose.yml: service web sets DB_PASSWORD to a literal value
  [high] sensitive_host_mount examples/docker-compose.yml: service web mounts sensitive host path /etc (/etc:/host-etc:ro)
  [medium] floating_tag examples/Dockerfile:2: base image 'ubuntu:latest' is not pinned to a digest or fixed tag

Summary: 2 critical, 5 high, 1 medium, 0 low - 8 finding(s)
```

The command exits with 1 because it found critical or high findings.

`--format json` prints:

```json
{
  "schema_version": 1,
  "findings": [
    {
      "code": "privileged",
      "severity": "critical",
      "file": "examples/docker-compose.yml",
      "line": null,
      "message": "service web runs privileged"
    }
  ],
  "summary": {"critical": 2, "high": 5, "medium": 1, "low": 0, "total": 8}
}
```

File type detection uses the file name (`Dockerfile*`, `*.dockerfile`,
`docker-compose*`, `compose.*`) and then the content (`FROM ...`, top-level
`services:`). Use `--type` when a file has another name. Compose findings point
to the service, not a line number.

## Checks

### Dockerfile

| Code | Severity | What it reports |
| --- | --- | --- |
| `root_user` | high | The final stage has no `USER` instruction, or its last `USER` is `root`, `0` or `0:0`. |
| `floating_tag` | medium | A `FROM` image has no tag, a `latest` tag or an empty tag, and is not a digest, a variable or a previous stage alias. |
| `secret_in_env` | high | `ENV` or `ARG` sets a key that looks secret (`password`, `secret`, `token`, `api_key`, `access_key`, `credential`, ...) to a literal value. |

### docker-compose

| Code | Severity | What it reports |
| --- | --- | --- |
| `privileged` | critical | `privileged: true` on a service. |
| `docker_socket_mount` | critical | A bind mount whose host path ends in `/docker.sock`. |
| `host_network` | high | `network_mode: host`. |
| `host_namespace` | high | `pid: host` or `ipc: host`. |
| `sensitive_host_mount` | high | A bind mount of `/`, `/etc`, `/root`, `/home`, `/proc`, `/sys`, `/dev`, `/boot`, `/var/run` or `/run` (any subpath). |
| `dangerous_capability` | high | `cap_add` includes `ALL` or `SYS_ADMIN`. |
| `secret_in_env` | high | `environment` (map or `KEY=value` list) sets a secret-like key to a literal value. |
| `root_user` | medium | `user` is `root`, `0` or `0:0`. |

Values that start with `$` (variable references), keys ending in `_FILE`, and
empty values are not reported as secrets.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | All files were read and have no critical or high findings. |
| `1` | At least one critical or high finding. |
| `2` | Unreadable file, unknown file type, or a compose file that cannot be parsed. |

## Limits

- The compose parser is a small block-YAML subset: mappings, lists of scalars,
  quoted scalars, inline comments and `key: value` pairs. Anchors, aliases,
  merge keys, flow mappings (`{...}`), multiline scalars, tabs, mapping items
  inside lists and nested content inside list items are not supported and fail
  with exit 2.
- Compose support covers the checks in the table. It does not check images,
  build contexts, `secrets`, `configs`, networks, healthchecks or resource
  limits.
- Dockerfile parsing joins `\` continuations, skips `#` comment lines and
  compares instruction keywords case-insensitively. Heredocs and parser
  directives are not interpreted.
- `root_user` in a Dockerfile is decided from the final stage's `USER`
  instructions; a `USER` inherited from a base image that is not a previous
  stage alias is unknown, so an image with a non-root default user can still
  be reported.
- A compose service without `user` is not reported, because the image may set
  a non-root user itself. An explicit `user: root`/`0` is reported.
- Secret detection is name based and literal based. It does not read secret
  values, does not detect secrets in `RUN`, `COPY`, labels or build args passed
  from outside, and can miss custom secret names.
- Findings are heuristic and static. The tool does not run Docker, inspect
  images or read a daemon.
- JSON output uses `schema_version` 1; new keys may be added without removing
  or renaming existing keys.

## Development

```console
$ python -m pip install -e ".[dev]"
$ ruff check .
$ ruff format --check .
$ mypy src
$ pytest --cov=dockerfile_audit --cov-fail-under=85
```

CI runs these checks with Python 3.10, 3.11 and 3.12. The `Release` workflow
checks the tag against `pyproject.toml`, builds the wheel and sdist, and
creates the GitHub release.

## License

MIT. See [LICENSE](LICENSE).
