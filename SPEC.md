# SPEC — secgate-precommit

**Deterministic pre-push supply-chain gate: entropy-based secret scanning,
lockfile/dependency auditing, typo-squat ("slopsquatting") detection, and GitHub
Actions hardening checks — one fast CLI, pre-commit hook, and SARIF output.**

## Problem

A pushed secret is permanent. A hallucinated package name (`pip install
reqeusts`) can execute attacker code at install time. A GitHub Actions workflow
that references `actions/checkout@v4` by tag, grants `write-all`, or checks out
PR code under `pull_request_target` is a confirmed remote-code-execution path.
These failures surface in production, not in review, because they live across
four different file formats and no single local tool checks all four.

## Scope — four scanner families

1. **Secrets** (`secrets.py`)
   - Shannon-entropy analysis of assignment values (`api_key`, `secret`,
     `token`, `password`, `client_secret`, …) with placeholder suppression
     (`changeme`, `example`, `your_`, `${...}`, `os.environ`, `process.env`).
   - High-confidence token formats: AWS access key ids, private-key PEM blocks,
     GitHub `ghp_/gho_/ghs_/github_pat_`, Slack `xox[baprs]-`, Stripe
     `sk_live_`, Google `AIza`, JWT triplets.
   - Evidence is masked (`AKIA…7K9Q`) so findings are safe to paste in tickets.
2. **Dependencies** (`deps.py`)
   - `package.json`, `requirements*.txt`, `pyproject.toml`.
   - Unpinned ranges (`*`, `latest`, `^`, `~`, `>=` open-ended), URL/VCS/Git
     dependencies, and missing lockfiles are reported with severity levels.
   - Typo-squat detection: a dependency one edit away from a bundled list of
     popular packages but not itself popular is flagged as a possible
     hallucination/slopsquat.
3. **GitHub Actions** (`actions.py`)
   - Unpinned `uses:` refs (tags/branches instead of a 40-hex commit SHA).
   - `permissions: write-all` or missing `permissions`.
   - `pull_request_target` + checkout of the PR head ref (the classic pwn-request).
   - `${{ github.event.* }}` interpolated inside `run:` (script injection).
   - `secrets: inherit` and unpinned `docker://` images.
4. **Lockfile drift** (`locks.py`, `--lock-baseline`)
   - Snapshot `package-lock.json` package versions; a later run with
     `--lock-baseline` reports added/changed/removed resolutions, which is how a
     dependency-confusion swap is caught before merge.

## Interfaces

- `secgate scan [PATHS...] [--staged] [--format text|json|sarif]
  [--fail-on error|warning|never] [--ignore-file FILE] [--lock-baseline FILE]`
- `secgate install-hook` — writes a `.git/hooks/pre-commit` that runs the gate.
- `.pre-commit-hooks.yaml` for the pre-commit framework.
- Inline suppression: append `secgate:ignore` to a line.

## Non-goals

- No network calls (no registry lookups): typo-squat detection is heuristic and
  documented as such.
- Not a replacement for GitHub secret scanning or full SAST — it is a fast,
  offline gate that runs before code exists on a server.

## Exit codes

`0` clean or below threshold, `1` findings at/above `--fail-on`, `2` usage/IO
error. Deterministic ordering of findings (path, line, rule) so CI diffs are
stable.
