from __future__ import annotations

import inspect
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

try:
    from ..models import TechEntry  # type: ignore
except Exception:  # pragma: no cover

    @dataclass
    class TechEntry:  # type: ignore[no-redef]
        name: str
        category: str
        version: str = ""
        source_files: list[str] = field(default_factory=list)
        status: str = "detected"
        confidence: str = "medium"
        risky: bool = False
        notes: str = ""


DEFAULT_EXCLUDES = {
    ".git",
    ".hg",
    ".svn",
    ".tox",
    ".venv",
    "venv",
    "env",
    "node_modules",
    "__pycache__",
    "dist",
    "build",
}
PACKAGE_TECH = {
    "react": "React",
    "react-dom": "React",
    "next": "Next.js",
    "vue": "Vue.js",
    "@vue/cli-service": "Vue CLI",
    "nuxt": "Nuxt",
    "svelte": "Svelte",
    "@sveltejs/kit": "SvelteKit",
    "@angular/core": "Angular",
    "@angular/cli": "Angular CLI",
    "vite": "Vite",
    "webpack": "Webpack",
    "rollup": "Rollup",
    "parcel": "Parcel",
    "typescript": "TypeScript",
    "tailwindcss": "Tailwind CSS",
    "bootstrap": "Bootstrap",
    "@mui/material": "Material UI",
    "antd": "Ant Design",
    "lucide-react": "Lucide Icons",
    "eslint": "ESLint",
    "prettier": "Prettier",
    "jest": "Jest",
    "vitest": "Vitest",
    "cypress": "Cypress",
    "@playwright/test": "Playwright",
}
CONFIG_TECH = {
    "vite.config.js": "Vite",
    "vite.config.ts": "Vite",
    "next.config.js": "Next.js",
    "next.config.mjs": "Next.js",
    "next.config.ts": "Next.js",
    "nuxt.config.js": "Nuxt",
    "nuxt.config.ts": "Nuxt",
    "svelte.config.js": "SvelteKit",
    "angular.json": "Angular",
    "webpack.config.js": "Webpack",
    "webpack.config.ts": "Webpack",
    "rollup.config.js": "Rollup",
    "rollup.config.ts": "Rollup",
    "tailwind.config.js": "Tailwind CSS",
    "tailwind.config.ts": "Tailwind CSS",
    "postcss.config.js": "PostCSS",
    "tsconfig.json": "TypeScript",
    ".eslintrc": "ESLint",
    ".eslintrc.js": "ESLint",
    ".eslintrc.json": "ESLint",
    "eslint.config.js": "ESLint",
    ".prettierrc": "Prettier",
    ".prettierrc.json": "Prettier",
    "prettier.config.js": "Prettier",
    "playwright.config.js": "Playwright",
    "playwright.config.ts": "Playwright",
    "cypress.config.js": "Cypress",
    "cypress.config.ts": "Cypress",
}


def detect(repo_path: str, config: dict) -> list[TechEntry]:
    """Detect JavaScript frontend frameworks, build tools, and UI tooling."""
    root = Path(repo_path)
    if not root.exists():
        return []

    evidence: dict[str, set[str]] = {}

    for path in _iter_files(root, config):
        rel = _rel(root, path)
        name = path.name
        lower_name = name.lower()

        if name == "package.json":
            _read_package_json(path, rel, evidence)
        if lower_name in CONFIG_TECH:
            _add(evidence, CONFIG_TECH[lower_name], f"Config file `{name}` at {rel}")
        elif lower_name.endswith((".jsx", ".tsx")):
            _add(evidence, "React", f"JSX/TSX component file at {rel}")
        elif lower_name.endswith(".vue"):
            _add(evidence, "Vue.js", f"Vue single-file component at {rel}")
        elif lower_name.endswith(".svelte"):
            _add(evidence, "Svelte", f"Svelte component at {rel}")

    entries: list[TechEntry] = []
    for label, lines in sorted(evidence.items()):
        entries.append(
            _entry(
                name=label,
                category=_category_for(label),
                confidence=_confidence_for(lines),
                evidence=sorted(lines)[:15],
                files=_files_from_lines(lines),
                description=f"{label} frontend technology detected.",
                tags=_tags_for(label),
            )
        )
    return entries


def _read_package_json(path: Path, rel: str, evidence: dict[str, set[str]]) -> None:
    try:
        data = json.loads(_read_text(path))
    except json.JSONDecodeError:
        return

    deps: dict[str, Any] = {}
    for key in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
        value = data.get(key)
        if isinstance(value, dict):
            deps.update(value)

    for package, label in PACKAGE_TECH.items():
        if package in deps:
            _add(evidence, label, f"Package `{package}` in {rel}")

    scripts = data.get("scripts")
    if isinstance(scripts, dict):
        for command in scripts.values():
            if not isinstance(command, str):
                continue
            for token, label in {
                "vite": "Vite",
                "next": "Next.js",
                "nuxt": "Nuxt",
                "webpack": "Webpack",
                "ng ": "Angular",
                "react-scripts": "Create React App",
            }.items():
                if token in f"{command} ":
                    _add(evidence, label, f"npm script references `{token.strip()}` in {rel}")


def _category_for(label: str) -> str:
    if label in {"Vite", "Webpack", "Rollup", "Parcel", "TypeScript", "PostCSS"}:
        return "Frontend Tooling"
    if label in {"ESLint", "Prettier", "Jest", "Vitest", "Cypress", "Playwright"}:
        return "Developer Tooling"
    if label in {"Tailwind CSS", "Bootstrap", "Material UI", "Ant Design", "Lucide Icons"}:
        return "UI Framework"
    return "Frontend Framework"


def _confidence_for(lines: set[str]) -> float:
    if any("Package `" in line or "Config file" in line for line in lines):
        return 0.9
    return 0.75


def _tags_for(label: str) -> list[str]:
    if _category_for(label) == "Frontend Tooling":
        return ["frontend", "build-tool"]
    if _category_for(label) == "Developer Tooling":
        return ["frontend", "quality"]
    if _category_for(label) == "UI Framework":
        return ["frontend", "ui"]
    return ["frontend", "framework"]


def _iter_files(root: Path, config: dict) -> list[Path]:
    exclude_parts = DEFAULT_EXCLUDES | set(config.get("exclude_paths") or [])
    return [path for path in root.rglob("*") if path.is_file() and not _is_excluded(root, path, exclude_parts)]


def _is_excluded(root: Path, path: Path, exclude_parts: set[str]) -> bool:
    rel_parts = path.relative_to(root).parts
    rel_path = "/".join(rel_parts)
    return any(part in exclude_parts for part in rel_parts) or rel_path in exclude_parts or any(rel_path.startswith(f"{item}/") for item in exclude_parts)


def _read_text(path: Path, limit: int = 1_000_000) -> str:
    try:
        if path.stat().st_size > limit:
            return ""
        return path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""


def _add(bucket: dict[str, set[str]], key: str, evidence: str) -> None:
    bucket.setdefault(key, set()).add(evidence)


def _files_from_lines(lines: set[str]) -> list[str]:
    files: set[str] = set()
    for line in lines:
        if " at " in line:
            files.add(line.rsplit(" at ", 1)[1])
        elif " in " in line:
            files.add(line.rsplit(" in ", 1)[1])
    return sorted(files)


def _rel(root: Path, path: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.as_posix()


def _entry(**kwargs: Any) -> TechEntry:
    evidence = kwargs.get("evidence") or []
    source_files = kwargs.get("source_files") or kwargs.get("files") or []
    notes = kwargs.get("notes") or kwargs.get("description") or ""
    if evidence:
        notes = "; ".join(filter(None, [notes, "Evidence: " + ", ".join(evidence[:5])]))
    payload = {
        "name": kwargs["name"],
        "category": str(kwargs["category"]).lower(),
        "version": kwargs.get("version") or "",
        "source_files": source_files,
        "status": kwargs.get("status") or "active",
        "confidence": _confidence(kwargs.get("confidence", "medium")),
        "risky": bool(kwargs.get("risky", False)),
        "notes": notes,
        "evidence": evidence,
        "files": source_files,
        "metadata": {"tags": kwargs.get("tags") or [], "detector": "frontend"},
        "detector": "frontend",
    }
    try:
        parameters = inspect.signature(TechEntry).parameters
        if any(param.kind == inspect.Parameter.VAR_KEYWORD for param in parameters.values()):
            return TechEntry(**payload)
        return TechEntry(**{key: value for key, value in payload.items() if key in parameters})
    except Exception:
        return TechEntry(**payload)


def _confidence(value: Any) -> str:
    if isinstance(value, str):
        return value
    try:
        numeric = float(value)
    except (TypeError, ValueError):
        return "medium"
    if numeric >= 0.85:
        return "high"
    if numeric >= 0.6:
        return "medium"
    return "low"
