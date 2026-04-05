# docker-compose-conftest-action

Policy-as-code starter repo for validating `docker-compose.yml` with Conftest + Rego.

## What this includes

- A secure sample `docker-compose.yml`
- A policy pack split by category:
  - `policy/security`
  - `policy/operations`
  - `policy/hygiene`
- Unit tests for policies (`conftest verify`)
- A GitHub Actions workflow that runs on pull requests

## Policy coverage

### Hard fails (`deny`)

- privileged containers
- root user (or missing explicit non-root user)
- dangerous Linux capabilities in `cap_add`
- missing `no-new-privileges:true`
- unpinned image tags / `latest`
- sensitive host bind mounts (including Docker socket)

### Advisory checks (`warn`)

- missing `healthcheck`
- missing restart policy
- missing CPU/memory constraints
- missing `read_only: true`
- broad host port exposure
- missing explicit networks
- non-standard service naming

## Usage

```bash
conftest test docker-compose.yml --policy policy
```

Run policy unit tests:

```bash
conftest verify --policy policy
```

## Example fixtures

- `tests/fixtures/secure-compose.yml` (expected to pass denies)
- `tests/fixtures/insecure-compose.yml` (expected to fail denies)

```bash
conftest test tests/fixtures/secure-compose.yml --policy policy
conftest test tests/fixtures/insecure-compose.yml --policy policy
```
