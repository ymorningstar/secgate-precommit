"""Dependency auditing: pinning hygiene, risky sources, and typo-squats."""

from __future__ import annotations

import json
import re
from pathlib import Path

try:  # Python 3.11+
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    import tomli as tomllib

from .finding import Finding

POPULAR_PY = {
    "requests", "flask", "django", "fastapi", "numpy", "pandas", "scipy",
    "scikit-learn", "torch", "tensorflow", "pydantic", "sqlalchemy", "celery",
    "pytest", "click", "typer", "rich", "httpx", "aiohttp", "boto3", "botocore",
    "pyyaml", "jinja2", "pillow", "matplotlib", "seaborn", "plotly", "openpyxl",
    "cryptography", "paramiko", "redis", "psycopg2", "pymongo", "duckdb",
    "polars", "arrow", "tqdm", "loguru", "structlog", "uvicorn", "gunicorn",
    "starlette", "werkzeug", "alembic", "marshmallow", "attrs", "orjson",
    "beautifulsoup4", "lxml", "scrapy", "selenium", "playwright", "z3-solver",
    "openai", "anthropic", "langchain", "transformers", "datasets", "onnxruntime",
    "xgboost", "lightgbm", "shap", "streamlit", "dash", "prefect", "dask",
    "pyarrow", "fastparquet", "babel", "python-dateutil", "pytz", "faker",
}

POPULAR_NPM = {
    "react", "react-dom", "next", "vue", "nuxt", "svelte", "angular", "express",
    "fastify", "koa", "hapi", "axios", "lodash", "underscore", "moment",
    "dayjs", "zod", "yup", "typescript", "webpack", "vite", "rollup", "esbuild",
    "babel", "eslint", "prettier", "jest", "vitest", "mocha", "chai", "cypress",
    "playwright", "puppeteer", "mongoose", "sequelize", "prisma", "typeorm",
    "knex", "pg", "mysql2", "sqlite3", "redis", "ioredis", "socket.io", "ws",
    "dotenv", "cors", "helmet", "morgan", "body-parser", "cookie-parser",
    "jsonwebtoken", "bcrypt", "bcryptjs", "passport", "nodemailer", "sharp",
    "tailwindcss", "postcss", "sass", "styled-components", "framer-motion",
    "three", "d3", "chart.js", "recharts", "redux", "zustand", "mobx",
    "react-router-dom", "commander", "yargs", "inquirer", "chalk", "ora",
    "uuid", "nanoid", "date-fns", "luxon", "rxjs", "swr", "react-query",
    "tanstack", "trpc", "graphql", "apollo", "urql", "openai", "anthropic",
}

_SOURCE_RISK = re.compile(r"^(git\+|git://|https?://|file:|link:|portal:)")


def _norm(name: str) -> str:
    return name.lower().replace("-", "").replace("_", "").replace(".", "")


def edit_distance(a: str, b: str) -> int:
    """Optimal-string-alignment distance (substitution, deletion, insertion,
    and adjacent transposition — the typo-squat patterns that matter)."""
    if abs(len(a) - len(b)) > 1:
        return 2
    rows, cols = len(a) + 1, len(b) + 1
    table = [[0] * cols for _ in range(rows)]
    for i in range(rows):
        table[i][0] = i
    for j in range(cols):
        table[0][j] = j
    for i in range(1, rows):
        for j in range(1, cols):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            table[i][j] = min(
                table[i - 1][j] + 1,
                table[i][j - 1] + 1,
                table[i - 1][j - 1] + cost,
            )
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                table[i][j] = min(table[i][j], table[i - 2][j - 2] + 1)
    return table[-1][-1]


def typosquat(name: str, ecosystem: str) -> str | None:
    """Return the popular package this name mimics, if any.

    Heuristic and offline by design: only names one edit away from a popular
    package, while not popular themselves, are reported.
    """
    popular = POPULAR_PY if ecosystem == "pypi" else POPULAR_NPM
    normalized = _norm(name)
    if normalized in {_norm(p) for p in popular}:
        return None
    if len(normalized) < 5:
        return None
    for candidate in popular:
        if edit_distance(normalized, _norm(candidate)) == 1:
            return candidate
    # Homoglyph-style hyphenation swap: uvicorn -> uvicorn-, express -> expres
    return None


def _range_findings(path: str, line: int, name: str, spec: str, ecosystem: str) -> list[Finding]:
    findings: list[Finding] = []
    clean = spec.strip()
    squatted = typosquat(name, ecosystem)
    if squatted:
        findings.append(
            Finding(
                path=path,
                line=line,
                rule_id="DEP003",
                severity="error",
                message=f"'{name}' is one edit away from popular package '{squatted}' (possible typosquat/hallucination)",
                evidence=name,
            )
        )
    if _SOURCE_RISK.match(clean):
        findings.append(
            Finding(
                path=path,
                line=line,
                rule_id="DEP004",
                severity="error",
                message=f"dependency '{name}' is fetched from a mutable source ({clean[:40]})",
                evidence=clean[:60],
            )
        )
        return findings
    if ecosystem == "npm":
        if clean in ("*", "latest", ""):
            findings.append(
                Finding(path=path, line=line, rule_id="DEP001", severity="error",
                        message=f"dependency '{name}' is unpinned ({clean or 'empty range'!r})", evidence=clean)
            )
        elif clean.startswith(("^", "~", ">", "<")):
            findings.append(
                Finding(path=path, line=line, rule_id="DEP002", severity="warning",
                        message=f"dependency '{name}' uses a floating range ({clean})", evidence=clean)
            )
    else:
        if not clean:
            findings.append(
                Finding(path=path, line=line, rule_id="DEP001", severity="error",
                        message=f"dependency '{name}' is unpinned (no version specifier)")
            )
        elif clean.startswith("==") and "*" not in clean:
            pass  # exact pin
        elif "*" in clean or clean in ("latest",):
            findings.append(
                Finding(path=path, line=line, rule_id="DEP001", severity="error",
                        message=f"dependency '{name}' is unpinned ({clean})", evidence=clean)
            )
        else:
            findings.append(
                Finding(path=path, line=line, rule_id="DEP002", severity="warning",
                        message=f"dependency '{name}' uses a non-exact specifier ({clean})", evidence=clean)
            )
    return findings


def scan_package_json(path: Path) -> list[Finding]:
    findings: list[Finding] = []
    text = path.read_text(encoding="utf-8", errors="replace")
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        return [Finding(path=path.as_posix(), line=1, rule_id="DEP000", severity="warning",
                        message=f"package.json is not valid JSON: {exc.msg}")]
    lines = text.splitlines()
    for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        for name, spec in (data.get(section) or {}).items():
            line = _find_line(lines, f'"{name}"')
            findings.extend(_range_findings(path.as_posix(), line, name, str(spec), "npm"))
    return findings


_REQ_LINE = re.compile(r"^(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)(?P<extras>\[[^\]]*\])?\s*(?P<spec>.*)$")


def scan_requirements(path: Path) -> list[Finding]:
    findings: list[Finding] = []
    for number, raw in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), start=1):
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        match = _REQ_LINE.match(line)
        if not match:
            continue
        findings.extend(
            _range_findings(path.as_posix(), number, match.group("name"), match.group("spec").strip(), "pypi")
        )
    return findings


def scan_pyproject(path: Path) -> list[Finding]:
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8", errors="replace"))
    except tomllib.TOMLDecodeError as exc:
        return [Finding(path=path.as_posix(), line=1, rule_id="DEP000", severity="warning",
                        message=f"pyproject.toml is not valid TOML: {exc}")]
    project = data.get("project") or {}
    requirement_sets: list[list[str]] = [list(project.get("dependencies") or [])]
    for extras in (project.get("optional-dependencies") or {}).values():
        requirement_sets.append(list(extras))
    findings: list[Finding] = []
    text = path.read_text(encoding="utf-8", errors="replace")
    for requirements in requirement_sets:
        for requirement in requirements:
            match = re.match(r"^(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)(?P<spec>.*)$", requirement)
            if not match:
                continue
            findings.extend(
                _range_findings(path.as_posix(), _find_line(text.splitlines(), match.group("name")),
                                match.group("name"), match.group("spec").strip(), "pypi")
            )
    return findings


def _find_line(lines: list[str], needle: str) -> int:
    for index, line in enumerate(lines, start=1):
        if needle in line:
            return index
    return 1
