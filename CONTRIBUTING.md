# Contributing to PeerHost

Thanks for contributing to PeerHost! This repository follows **Gitflow**, **Conventional Commits**, and a `src/peerhost` package layout with automated quality gates.

## Branching Model (Gitflow)

| Branch | Purpose | Base Branch | Merge Target |
| :--- | :--- | :--- | :--- |
| `main` | Production-ready releases, tagged `vX.Y.Z` (never push directly) | — | — |
| `develop` | Primary integration branch for upcoming releases | `main` | `release/*` → `main` |
| `feature/<slug>` | New capabilities, refactors, docs, or tooling | `develop` | `develop` |
| `bugfix/<slug>` | Non-urgent fixes for `develop` | `develop` | `develop` |
| `release/<version>` | Release stabilization, version bump, changelog | `develop` | `main` (tagged `v<version>`) **and** `develop` |
| `hotfix/<version>` | Urgent production fixes | `main` | `main` (tagged `v<version>`) **and** `develop` |
| `support/<slug>` | Long-lived maintenance branches (if ever needed) | `main` | — |

### Configure Local Gitflow Settings

If you use `git-flow` (optional), configure prefixes consistently with this repository:

```bash
git config gitflow.branch.master main
git config gitflow.branch.develop develop
git config gitflow.prefix.feature feature/
git config gitflow.prefix.bugfix bugfix/
git config gitflow.prefix.release release/
git config gitflow.prefix.hotfix hotfix/
git config gitflow.prefix.support support/
git config gitflow.prefix.versiontag v
```

Or use plain `git`:

```bash
git fetch origin
git checkout -b feature/my-change origin/develop
```

## Commit Messages (Conventional Commits)

Format commit subjects as:

```text
<type>(<optional-scope>): <imperative summary>
```

Common types: `feat`, `fix`, `refactor`, `security`, `test`, `docs`, `chore`, `build`, `ci`, `perf`.

Examples:
- `feat(server): enforce upload size cap in world store`
- `fix(client): drain subprocess stderr to prevent pipe deadlock`
- `security(auth): verify JWT exp claim and active token digest`
- `docs(adr): record src/peerhost deep-module architecture`

## Local Setup

Requires **Python 3.11+** (CI runs on **Python 3.12**).

```bash
python3 -m venv .venv
source .venv/bin/activate  # Windows PowerShell: .venv\Scripts\Activate.ps1

# Install editable package with server, client, launcher, and dev/QA extras:
uv pip install --python .venv/bin/python -e ".[dev]"
# Or without uv:
pip install -e ".[dev]"
```

Create local runtime config files from the committed templates (never commit real secrets or `.env`):

```bash
cp .env.example .env
cp app/settings.example.json app/settings.json
cp client/settings.example.json client/settings.json
```

Generate strong secrets for `PEERHOST_SECRET_KEY` and `PEERHOST_API_KEY`:

```bash
python3 -c "import secrets; print(secrets.token_hex(32))"
```

## Verification Before Opening a PR

Run the full check suite locally before requesting review:

```bash
ruff check src tests app/main.py client/client.py client_launcher/launcher.py client_launcher/bootstrap.py
mypy src app/main.py client/client.py client_launcher/launcher.py client_launcher/bootstrap.py
bandit -r src app/main.py client/client.py client_launcher/launcher.py client_launcher/bootstrap.py -c pyproject.toml
pytest -v
```

## Pull Request Workflow

1. Open feature and bugfix pull requests against **`develop`** (only `release/*` and `hotfix/*` PRs target `main`).
2. Fill out `.github/PULL_REQUEST_TEMPLATE.md` completely, linking relevant issues or ADRs.
3. Keep PRs focused, include tests covering new behavior and security boundaries, and ensure all CI checks pass.
4. Keep terminology aligned with [GLOSSARY.md](GLOSSARY.md). If a change reverses or introduces a hard-to-reverse architectural trade-off, add or update an ADR under `docs/adr/`.
5. Never commit `.env`, `app/settings.json`, `client/settings.json`, `app/storage/meta/session.json`, tunnel certificates, tokens, or world data.
