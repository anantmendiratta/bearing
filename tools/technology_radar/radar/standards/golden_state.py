from __future__ import annotations

import re
from pathlib import Path

from ..models import GoldenCheck, TechEntry


DEFAULT_WEIGHTS = {
    "has_owner": ("ownership", "high", 2.0),
    "has_run_instructions": ("ownership", "medium", 1.5),
    "has_env_docs": ("ownership", "high", 1.5),
    "has_deployment_docs": ("ownership", "medium", 1.0),
    "has_dependency_manifest": ("dependencies", "high", 2.0),
    "has_lockfile": ("dependencies", "medium", 1.5),
    "has_runtime_version": ("dependencies", "medium", 1.0),
    "no_risky_deps": ("dependencies", "high", 2.0),
    "no_committed_secrets": ("security", "high", 3.0),
    "has_auth_docs": ("security", "medium", 1.5),
    "has_tests": ("quality", "high", 2.5),
    "has_ci_cd": ("quality", "high", 2.0),
    "has_health_check": ("quality", "medium", 1.0),
    "has_api_docs": ("quality", "medium", 1.0),
    "has_structured_logging": ("operations", "low", 1.0),
    "has_observability_docs": ("operations", "medium", 1.5),
    "has_migration_strategy": ("operations", "medium", 1.0),
    "has_backup_docs": ("operations", "low", 0.5),
}


def run_checks(repo_path: str, config: dict, technologies: list[TechEntry], secret_warnings: list[dict]) -> list[GoldenCheck]:
    repo = Path(repo_path).expanduser().resolve()
    return [
        _has_owner(repo),
        _has_run_instructions(repo),
        _has_env_docs(repo),
        _has_deployment_docs(repo),
        _has_dependency_manifest(repo),
        _has_lockfile(repo),
        _has_runtime_version(repo),
        _no_risky_deps(technologies),
        _no_committed_secrets(secret_warnings),
        _has_auth_docs(repo, technologies),
        _has_tests(repo),
        _has_ci_cd(technologies),
        _has_health_check(repo, technologies),
        _has_api_docs(repo, technologies),
        _has_structured_logging(repo, technologies),
        _has_observability_docs(repo, technologies),
        _has_migration_strategy(repo, technologies),
        _has_backup_docs(repo, technologies),
    ]


def compute_score(checks: list[GoldenCheck], config: dict) -> tuple[int, str]:
    total_weight = 0.0
    earned_weight = 0.0
    golden_config = config.get("golden_state", {})
    if not isinstance(golden_config, dict):
        golden_config = {}
    weights = golden_config.get("weights", {})
    if not isinstance(weights, dict):
        weights = {}
    skip = set(golden_config.get("skip", []))
    for check in checks:
        w = float(weights.get(check.id, check.weight))
        if check.id in skip:
            continue
        total_weight += w
        if check.status == "PASS":
            earned_weight += w
        elif check.status == "WARNING":
            earned_weight += w * 0.5
    score = round((earned_weight / total_weight) * 100) if total_weight > 0 else 0
    band = "green" if score >= 80 else "amber" if score >= 50 else "red"
    return score, band


def _check(check_id: str, name: str, status: str, evidence: list[str], recommendation: str) -> GoldenCheck:
    category, severity, weight = DEFAULT_WEIGHTS[check_id]
    return GoldenCheck(
        id=check_id,
        name=name,
        category=category,
        status=status,
        evidence=sorted(set(evidence)),
        recommendation=recommendation,
        severity=severity,
        weight=weight,
    )


def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        try:
            return path.read_text(encoding="latin-1")
        except OSError:
            return ""
    except OSError:
        return ""


def _rel(repo: Path, path: Path) -> str:
    try:
        return path.relative_to(repo).as_posix()
    except ValueError:
        return path.as_posix()


def _exists(repo: Path, *names: str) -> list[str]:
    return [name for name in names if (repo / name).exists()]


def _readme(repo: Path) -> str:
    return _read(repo / "README.md")


def _docs_files(repo: Path) -> list[Path]:
    docs = repo / "docs"
    return [p for p in docs.rglob("*") if p.is_file()] if docs.exists() else []


def _readme_and_docs(repo: Path) -> list[tuple[str, str]]:
    files = []
    if (repo / "README.md").exists():
        files.append(("README.md", _read(repo / "README.md")))
    files.extend((_rel(repo, path), _read(path)) for path in _docs_files(repo))
    return files


def _has_section(text: str, words: list[str]) -> bool:
    return any(re.search(rf"(?im)^#+\s+.*\b{re.escape(word)}\b", text) for word in words)


def _tech_names(technologies: list[TechEntry]) -> set[str]:
    return {tech.name.lower() for tech in technologies}


def _has_category(technologies: list[TechEntry], *categories: str) -> bool:
    wanted = set(categories)
    return any(tech.category in wanted for tech in technologies)


def _has_owner(repo: Path) -> GoldenCheck:
    evidence = _exists(repo, "CODEOWNERS", ".github/CODEOWNERS", "catalog-info.yaml")
    readme = _readme(repo)
    if re.search(r"(?i)\b(owner:|maintained by|team:)\b", readme):
        evidence.append("README.md")
    return _check("has_owner", "Has Owner", "PASS" if evidence else "FAIL", evidence, "Add CODEOWNERS, catalog-info.yaml, or owner/team metadata to README.md.")


def _has_run_instructions(repo: Path) -> GoldenCheck:
    path = repo / "README.md"
    if not path.exists():
        return _check("has_run_instructions", "Has Run Instructions", "FAIL", [], "Add README.md with setup and run instructions.")
    text = _read(path)
    status = "PASS" if _has_section(text, ["getting started", "installation", "how to run", "quickstart", "setup"]) else "WARNING"
    return _check("has_run_instructions", "Has Run Instructions", status, ["README.md"], "Add a clear Getting Started, Installation, Setup, Quickstart, or How to Run section.")


def _has_env_docs(repo: Path) -> GoldenCheck:
    env = repo / ".env.example"
    if env.exists() and _read(env).strip():
        return _check("has_env_docs", "Has Environment Docs", "PASS", [".env.example"], "")
    if re.search(r"(?i)environment variables", _readme(repo)):
        return _check("has_env_docs", "Has Environment Docs", "WARNING", ["README.md"], "Add a populated .env.example file.")
    return _check("has_env_docs", "Has Environment Docs", "FAIL", [], "Add .env.example or document required environment variables.")


def _has_deployment_docs(repo: Path) -> GoldenCheck:
    evidence = []
    if (repo / "DEPLOYMENT.md").exists():
        evidence.append("DEPLOYMENT.md")
    evidence.extend(_rel(repo, p) for p in _docs_files(repo) if "deploy" in p.name.lower())
    if _has_section(_readme(repo), ["deployment", "deploy"]):
        evidence.append("README.md")
    if evidence:
        return _check("has_deployment_docs", "Has Deployment Docs", "PASS", evidence, "")
    deploy_files = list(repo.rglob("*deploy*"))
    status = "FAIL" if deploy_files else "UNKNOWN"
    return _check("has_deployment_docs", "Has Deployment Docs", status, [], "Add deployment documentation, for example DEPLOYMENT.md or docs/deploy.md.")


def _has_dependency_manifest(repo: Path) -> GoldenCheck:
    evidence = _exists(repo, "requirements.txt", "pyproject.toml", "Pipfile", "package.json")
    return _check("has_dependency_manifest", "Has Dependency Manifest", "PASS" if evidence else "FAIL", evidence, "Add a supported dependency manifest.")


def _has_lockfile(repo: Path) -> GoldenCheck:
    locks = _exists(repo, "Pipfile.lock", "poetry.lock", "package-lock.json", "yarn.lock", "pnpm-lock.yaml")
    manifests = _exists(repo, "requirements.txt", "pyproject.toml", "Pipfile", "package.json")
    status = "PASS" if locks else "WARNING" if manifests else "FAIL"
    return _check("has_lockfile", "Has Lockfile", status, locks or manifests, "Commit a lockfile for deterministic installs.")


def _has_runtime_version(repo: Path) -> GoldenCheck:
    evidence = _exists(repo, ".python-version", ".nvmrc", ".tool-versions", "runtime.txt")
    if evidence:
        return _check("has_runtime_version", "Has Runtime Version", "PASS", evidence, "")
    pyproject = _read(repo / "pyproject.toml")
    if re.search(r"(?m)^\s*python\s*=", pyproject):
        return _check("has_runtime_version", "Has Runtime Version", "WARNING", ["pyproject.toml"], "Prefer a repo-level runtime version file such as .python-version or .tool-versions.")
    return _check("has_runtime_version", "Has Runtime Version", "UNKNOWN", [], "Add .python-version, .nvmrc, .tool-versions, or runtime.txt.")


def _no_risky_deps(technologies: list[TechEntry]) -> GoldenCheck:
    risky = [tech for tech in technologies if tech.risky]
    evidence = [f"{tech.name} ({', '.join(tech.source_files)})" for tech in risky]
    return _check("no_risky_deps", "No Risky Dependencies", "FAIL" if risky else "PASS", evidence, "Remove, upgrade, or explicitly accept the detected risky dependencies.")


def _no_committed_secrets(secret_warnings: list[dict]) -> GoldenCheck:
    evidence = [f"{item.get('file', item.get('path'))}:{item.get('line')} {item.get('pattern', item.get('kind'))}" for item in secret_warnings]
    return _check("no_committed_secrets", "No Committed Secrets", "FAIL" if secret_warnings else "PASS", evidence, "Remove committed secrets and rotate exposed credentials.")


def _has_auth_docs(repo: Path, technologies: list[TechEntry]) -> GoldenCheck:
    names = _tech_names(technologies)
    auth_lib = any(name in names for name in ["pyjwt", "python-jose", "passlib", "cryptography", "django-allauth", "authlib", "oauthlib"])
    for path, text in _readme_and_docs(repo):
        if _has_section(text, ["authentication", "authorization", "auth"]):
            return _check("has_auth_docs", "Has Auth Docs", "PASS", [path], "")
    if not auth_lib:
        return _check("has_auth_docs", "Has Auth Docs", "UNKNOWN", [], "No auth library detected.")
    mentioned = any(re.search(r"(?i)authentication|authorization|auth", text) for _, text in _readme_and_docs(repo))
    return _check("has_auth_docs", "Has Auth Docs", "PASS" if mentioned else "WARNING", ["README.md"] if mentioned else [], "Document authentication and authorization behavior.")


def _has_tests(repo: Path) -> GoldenCheck:
    test_dirs = [repo / "tests", repo / "test"]
    test_files = [p for d in test_dirs if d.exists() for p in d.rglob("test*.*")]
    test_files.extend(repo.rglob("test_*.py"))
    test_files.extend(repo.rglob("*.test.js"))
    config = _exists(repo, "pytest.ini", "setup.cfg")
    package = _read(repo / "package.json")
    has_script = bool(re.search(r'"test"\s*:', package))
    evidence = [_rel(repo, p) for p in test_files[:10]] + config + (["package.json"] if has_script else [])
    status = "PASS" if test_files or has_script or config else "FAIL"
    if config and not test_files and not has_script:
        status = "WARNING"
    return _check("has_tests", "Has Tests", status, evidence, "Add automated tests and a clear test command.")


def _has_ci_cd(technologies: list[TechEntry]) -> GoldenCheck:
    evidence = [", ".join(tech.source_files) for tech in technologies if tech.category == "ci_cd"]
    return _check("has_ci_cd", "Has CI/CD", "PASS" if evidence else "FAIL", evidence, "Add CI/CD configuration such as GitHub Actions.")


def _has_health_check(repo: Path, technologies: list[TechEntry]) -> GoldenCheck:
    web = _has_category(technologies, "backend_framework", "api_layer", "frontend_framework")
    evidence = []
    dockerfile = repo / "Dockerfile"
    if "HEALTHCHECK" in _read(dockerfile):
        evidence.append("Dockerfile")
    for path in list(repo.glob("k8s/*.yaml")) + list(repo.glob("kubernetes/*.yaml")):
        if re.search(r"livenessProbe|readinessProbe", _read(path)):
            evidence.append(_rel(repo, path))
    for path in repo.rglob("*"):
        if path.is_file() and path.suffix in {".py", ".js", ".ts"} and re.search(r'["\']/(health|healthz)["\']', _read(path)):
            evidence.append(_rel(repo, path))
    if evidence:
        return _check("has_health_check", "Has Health Check", "PASS", evidence, "")
    return _check("has_health_check", "Has Health Check", "UNKNOWN" if not web else "FAIL", [], "Add a health endpoint or platform health check.")


def _has_api_docs(repo: Path, technologies: list[TechEntry]) -> GoldenCheck:
    evidence = _exists(repo, "openapi.yaml", "openapi.json", "swagger.yaml")
    names = _tech_names(technologies)
    if names.intersection({"drf-spectacular", "drf-yasg", "flasgger"}):
        evidence.extend([tech.name for tech in technologies if tech.name.lower() in {"drf-spectacular", "drf-yasg", "flasgger"}])
    evidence.extend(_rel(repo, p) for p in _docs_files(repo) if "api" in p.name.lower())
    if evidence:
        return _check("has_api_docs", "Has API Docs", "PASS", evidence, "")
    api = _has_category(technologies, "api_layer", "backend_framework")
    return _check("has_api_docs", "Has API Docs", "UNKNOWN" if not api else "FAIL", [], "Add OpenAPI/Swagger docs or API documentation.")


def _has_structured_logging(repo: Path, technologies: list[TechEntry]) -> GoldenCheck:
    names = _tech_names(technologies)
    structured = names.intersection({"structlog", "python-json-logger", "loguru", "pino", "winston"})
    if structured:
        return _check("has_structured_logging", "Has Structured Logging", "PASS", sorted(structured), "")
    evidence = []
    for path in repo.rglob("*.py"):
        if "import logging" in _read(path):
            evidence.append(_rel(repo, path))
    return _check("has_structured_logging", "Has Structured Logging", "WARNING" if evidence else "UNKNOWN", evidence[:10], "Adopt structured logging such as structlog, python-json-logger, loguru, pino, or winston.")


def _has_observability_docs(repo: Path, technologies: list[TechEntry]) -> GoldenCheck:
    names = _tech_names(technologies)
    tools = {"sentry", "datadog", "newrelic", "new relic", "grafana"}
    detected = names.intersection(tools)
    docs = [(path, text) for path, text in _readme_and_docs(repo) if re.search(r"(?i)sentry|datadog|new\s*relic|grafana|observability|monitoring", text)]
    if detected and docs:
        return _check("has_observability_docs", "Has Observability Docs", "PASS", sorted(detected) + [docs[0][0]], "")
    if detected:
        return _check("has_observability_docs", "Has Observability Docs", "WARNING", sorted(detected), "Document observability tooling and operational ownership.")
    if docs:
        return _check("has_observability_docs", "Has Observability Docs", "UNKNOWN", [docs[0][0]], "Mention the concrete observability tooling used.")
    return _check("has_observability_docs", "Has Observability Docs", "FAIL", [], "Add observability tooling and document how to use it.")


def _has_migration_strategy(repo: Path, technologies: list[TechEntry]) -> GoldenCheck:
    evidence = _exists(repo, "alembic.ini")
    migration_dirs = [p for p in repo.rglob("migrations") if p.is_dir()]
    evidence.extend(_rel(repo, p) for p in migration_dirs[:10])
    if (repo / "manage.py").exists() and migration_dirs:
        evidence.append("manage.py")
    if evidence:
        return _check("has_migration_strategy", "Has Migration Strategy", "PASS", evidence, "")
    db = _has_category(technologies, "database")
    return _check("has_migration_strategy", "Has Migration Strategy", "UNKNOWN" if not db else "FAIL", [], "Add or document database migration strategy.")


def _has_backup_docs(repo: Path, technologies: list[TechEntry]) -> GoldenCheck:
    evidence = [path for path, text in _readme_and_docs(repo) if re.search(r"(?i)\bbackup\b|\brestore\b|disaster recovery|\bDR\b", text)]
    if evidence:
        return _check("has_backup_docs", "Has Backup Docs", "PASS", evidence, "")
    db = _has_category(technologies, "database")
    return _check("has_backup_docs", "Has Backup Docs", "UNKNOWN" if not db else "FAIL", [], "Document backup, restore, and disaster recovery procedures.")
