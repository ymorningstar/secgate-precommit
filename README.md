# secgate-precommit

**The last 500 milliseconds before `git push`: catch committed secrets, floating dependencies, hallucinated package names, and GitHub Actions footguns — offline, deterministically, with exit codes your CI can trust.**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![CI](https://github.com/ymorningstar/secgate-precommit/actions/workflows/ci.yml/badge.svg)](https://github.com/ymorningstar/secgate-precommit/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776ab.svg)](https://www.python.org/)
![Offline](https://img.shields.io/badge/network-none-success)

![Live Demo](docs/demo.gif)

*Recorded from a real run: Scanning the planted examples: secret, typosquat, and pwn-request findings.*

**Windows download:** the one-file `secgate.exe` on [Releases](https://github.com/ymorningstar/secgate-precommit/releases/latest) needs no Python install and runs the same `scan`, `lock-snapshot`, and SARIF gate commands.

```text
$ secgate scan examples
secgate 0.2.0 - 4 file(s) scanned
ERROR   examples/.github/workflows/ci.yml:3 [ACT002] workflow grants 'permissions: write-all'
ERROR   examples/.github/workflows/ci.yml:10 [ACT004] pull_request_target workflow checks out untrusted PR head code (pwn-request)
ERROR   examples/config-with-secrets.py:3 [SEC001] possible AWS access key id committed in source (AKIA...LE)
ERROR   examples/package.json:6 [DEP003] 'lodahs' is one edit away from popular package 'lodash' (possible typosquat/hallucination)
ERROR   examples/requirements.txt:4 [DEP001] dependency 'flask' is unpinned (no version specifier)
... (12 more findings omitted for brevity)
summary: 8 error(s), 9 warning(s), 0 info, 0 suppressed (fail-on: error)
```

## What still ships to main without a gate

Four failure classes share one property: they are cheap to catch locally and
expensive to catch in production.

- **A secret in a committed file is permanent.** Rotating a leaked AWS key is
  incident response; never pushing it is a 20 ms check.
- **A hallucinated dependency is an execution channel.** `pip install reqeusts`
  looks fine in review and runs whatever the squatter published.
- **A floating GitHub Action tag is a supply-chain bet.** `uses: actions/checkout@v4`
  resolves to whatever the tag points at in the victim repo's future.
- **A `pull_request_target` that checks out PR code is remote code execution
  with repository secrets attached** — the "pwn request" pattern behind several
  public advisories.

Existing tools cover one column each: secret scanners don't read workflows,
dependency auditors don't read `run:` blocks, and hosted checks need the code to
already exist on someone's server. secgate reads all four file families in a
single deterministic pass.

## The four checks

| Family | Rule ids | What it examines |
| --- | --- | --- |
| Secrets | `SEC001`–`SEC010` | Token formats (AWS, GitHub, Slack, Stripe, Google, JWT, PEM) plus Shannon-entropy assignments with placeholder/hash suppression |
| Dependencies | `DEP000`–`DEP004` | `package.json`, `requirements*.txt`, `pyproject.toml`: pinning, VCS/URL sources, and one-edit typo-squats |
| GitHub Actions | `ACT000`–`ACT006` | SHA pinning, `permissions`, `pull_request_target` + PR-head checkout, `${{ github.event.* }}` in `run:`, `secrets: inherit`, docker digests |
| Lock drift | `LOCK001`–`LOCK003` | `package-lock.json` resolution changes against a saved snapshot |

Every finding is deterministic and stably ordered (`path`, `line`, `rule_id`),
so CI diffs do not churn. Evidence is masked (`AKIA...LE`) before it reaches a
terminal or ticket.

## Under the hood

```mermaid
flowchart LR
    A[git staged files / paths] --> B{dispatch}
    B -->|package.json · requirements · pyproject| C[dependency audit<br/>pin + source + typo distance]
    B -->|.github/workflows/*.yml| D[Actions audit<br/>pinning · permissions · pwn-request]
    B -->|package-lock.json| E[lock snapshot / drift]
    B -->|everything text| F[secret scan<br/>token regexes + entropy]
    C --> G[Findings<br/>sorted · masked · suppressions]
    D --> G
    E --> G
    F --> G
    G --> H[text · JSON · SARIF 2.1.0]
    G --> I[exit 0 / 1]
```

- Entropy: Shannon entropy per assigned value with a 3.2-bit threshold; values
  that are placeholders (`changeme`, `${ENV}`, `os.environ`), UUIDs, or
  40/64-char commit/checksum hashes are suppressed. 32-hex values stay flagged —
  they are as likely an API key as an MD5.
- Typo-squats: optimal-string-alignment distance = 1 against a bundled list of
  popular PyPI/npm packages. Offline by design; a name one keystroke from
  `requests` but not itself popular is the classic slopsquat.
- Actions checks parse the real YAML (PyYAML) and re-locate the offending line
  textually, because YAML drops line numbers at parse time.

```text
secgate-precommit/
├── src/secgate/
│   ├── finding.py     # Finding model, masking, stable fingerprints
│   ├── secrets.py     # entropy + token formats + binary skip
│   ├── deps.py        # package.json / requirements / pyproject + typo-squats
│   ├── actions.py     # workflow hardening audit
│   ├── locks.py       # package-lock snapshot + drift
│   ├── scanner.py     # discovery, dispatch, ignore patterns
│   ├── ignore.py      # .secgateignore fnmatch support
│   ├── sarif.py       # SARIF 2.1.0
│   ├── cli.py         # scan / install-hook / lock-snapshot
│   └── hook.py        # pre-commit framework entry point
├── examples/          # deliberately vulnerable fixtures
├── benchmarks/        # measured RESULTS.md
└── tests/             # 40 tests
```

## First run

**PowerShell**

```powershell
git clone https://github.com/ymorningstar/secgate-precommit.git
cd secgate-precommit
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
secgate scan examples
```

**macOS / Linux**

```bash
git clone https://github.com/ymorningstar/secgate-precommit.git
cd secgate-precommit
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
secgate scan examples
```

**Docker**

```bash
docker build -t secgate .
docker run --rm -v "$PWD:/work" secgate scan /work/examples
```

Installing into the repo you actually want to guard is the same command from
that repo's root: `pip install /path/to/secgate-precommit`, then
`secgate install-hook`. The hook refuses to overwrite a foreign `pre-commit`
file unless you pass `--force`.

## Command reference

### `secgate scan [PATHS...] [--staged]`

| Flag | Behaviour |
| --- | --- |
| `--staged` | Scan only `git diff --cached` additions/modifications |
| `--format text\|json\|sarif` | Terminal summary, machine JSON, or SARIF 2.1.0 for code scanning |
| `--fail-on error\|warning\|never` | Exit-code threshold (default `error`) |
| `--ignore-file FILE` | fnmatch patterns; defaults to `./.secgateignore` when present |
| `--baseline FILE` | Suppress findings recorded in an accepted-risk baseline |
| `--write-baseline FILE` | Snapshot current findings and exit 0 |
| `--lock-baseline FILE` | Compare `package-lock.json` against a saved snapshot |

Inline suppression: append `secgate:ignore` to any line.

### `secgate install-hook`

Writes `.git/hooks/pre-commit` (or `--hook-path`) that runs
`secgate scan --staged --fail-on error`.

### `secgate lock-snapshot [package-lock.json] --out FILE`

Saves resolved versions (`node_modules/name → version`, v1/v2/v3 lockfiles).
Run it on main after each merge; pass the file as `--lock-baseline` on PRs to
see exactly which resolutions moved — the dependency-confusion swap detector.

## Pulling it into your pipeline

**Git hook in one command.** `secgate install-hook` in the repo you want to
protect. Every commit scans staged files only; a leaked key never reaches a
remote.

**PR gate with frozen legacy debt.** On the first day, run
`secgate scan . --write-baseline .secgate-baseline.json`, commit the baseline,
then gate PRs with `--baseline .secgate-baseline.json --format sarif` and upload
the SARIF. Old accepted findings stay quiet; any new secret, typo-squat, or
pwn-request fails the check with a stable fingerprint.

**Supply-chain sentinel for lockfiles.** Snapshot `package-lock.json` on `main`;
on PRs run `secgate scan package-lock.json --lock-baseline snapshot.json
--fail-on warning` to fail when a dependency resolution changes without a
corresponding `package.json` change.

## Measured performance

From [`benchmarks/RESULTS.md`](benchmarks/RESULTS.md) — wall clock, measured by
executing the scanner over a synthetic 301-file repository (Python 3.14.10,
Windows 11):

| metric | value |
| --- | --- |
| files scanned | 301 |
| findings | 17 |
| total | 478 ms |
| per file | 1.59 ms |
| throughput | 630 files/s |

Reproduce with `python benchmarks/bench.py`.

## Trade-offs and blind spots

- **Typo-squat detection is a heuristic, not a registry lookup.** A name that is
  one edit from a popular package but genuinely new will be flagged; verify
  before renaming. There is no network call anywhere in the tool.
- **Entropy scanning is vocabulary-based.** Secrets assigned through helper
  functions (`load_secret()`) or assembled at runtime are not visible.
- **Files over 1 MB and binaries are skipped** to bound memory; scan them with a
  dedicated tool if your policy requires it.
- **Workflow line numbers are best-effort** (text search of the parsed node).
- **Actions checks cover security-relevant patterns, not all of them.** Reusable
  workflow callers, expression injection in `with:`, and artifact poisoning are
  not modelled.

## FAQ

**Why did my placeholder get flagged?** Placeholders are recognized by value
(`changeme`, `example`, `your_`) and context; a random-looking token in a test
fixture is indistinguishable from a real one, so use a recognizable placeholder
or `secgate:ignore`.

**Does it scan git history?** No — this gates what you are about to push. For
history, rotate and use a history-aware scanner.

**Can it run inside pre-commit?** Yes: `.pre-commit-hooks.yaml` exposes the
`secgate` hook with `types: [text]`.

**Why is `left-pad: "*"` an error but `vitest: "^2.1.0"` only a warning?**
`*` accepts any version from any publisher; a caret range at least constrains
the major line. Both are non-exact; severity reflects exploitability.

## License

MIT © Youssif Abdelfattah
