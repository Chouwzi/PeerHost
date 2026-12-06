## Summary

<!-- Describe what this PR changes and why. -->

## Type of Change

- [ ] `feature/*` — New feature or refactor (targets `develop`)
- [ ] `bugfix/*` — Bug fix (targets `develop`)
- [ ] `release/*` — Release preparation (targets `main`, back-merge to `develop`)
- [ ] `hotfix/*` — Urgent production fix (targets `main`, back-merge to `develop`)
- [ ] `docs` / `chore` / `ci` — Documentation, maintenance, or workflow update (targets `develop`)

## Checklist

- [ ] **Target branch:** PR targets `develop` (or `main` only for `release/*` / `hotfix/*`).
- [ ] **Commits:** Follow Conventional Commits (`feat`, `fix`, `refactor`, `security`, `test`, `docs`, `chore`, `ci`).
- [ ] **Tests:** Added or updated automated tests; `pytest -v` passes locally.
- [ ] **Lint & Types:** `ruff check src tests app/main.py client/client.py client_launcher/launcher.py client_launcher/bootstrap.py` and `mypy src app/main.py client/client.py client_launcher/launcher.py client_launcher/bootstrap.py` pass with zero errors.
- [ ] **Security scan:** `bandit -r src app/main.py client/client.py client_launcher/launcher.py client_launcher/bootstrap.py -c pyproject.toml` passes with no unaddressed findings.
- [ ] **Security review:** Verified path traversal bounds, auth/token checks, input validation, upload/size limits, and subprocess safety where touched. No secrets, `.env`, `settings.json`, or `session.json` committed.
- [ ] **Docs & Domain Model:** Updated `README*`, `.env.example`, `*.example.json`, `GLOSSARY.md`, or `docs/adr/` if contracts or terms changed.

## Verification Output

<!-- Paste brief summary of commands run (pytest, ruff, mypy, bandit) or manual test steps. -->
