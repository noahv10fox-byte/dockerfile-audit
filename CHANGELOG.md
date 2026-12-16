# Changelog

## [0.1.0] - 2026-12-16

### Added
- `dockerfile-audit` command for Dockerfiles and docker-compose files.
- Dockerfile checks: root user, floating base image tags and secrets in
  `ENV`/`ARG`.
- Compose checks: privileged services, Docker socket and sensitive host
  mounts, host networking, host namespaces, dangerous capabilities, root user
  and literal secrets in `environment`.
- Text and JSON output with `schema_version` 1.
