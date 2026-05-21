#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import sys
from dataclasses import fields
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from radar.diff import compute_diff, write_diff_md
from radar.models import GoldenCheck, RadarReport, TechEntry
from radar.report import write_dashboard_html, write_golden_state_md, write_json, write_technology_radar_md
from radar.scanner import scan


def _coerce_scalar(value: str) -> Any:
    value = value.strip()
    if " #" in value:
        value = value.split(" #", 1)[0].rstrip()
    if value in {"{}", "[]"}:
        return {} if value == "{}" else []
    if value in {"true", "True"}:
        return True
    if value in {"false", "False"}:
        return False
    if value.startswith(("'", '"')) and value.endswith(("'", '"')):
        return value[1:-1]
    return value


def _minimal_yaml(text: str) -> dict:
    data: dict[str, Any] = {}
    stack: list[tuple[int, Any]] = [(-1, data)]
    last_key_at_indent: dict[int, tuple[Any, str]] = {}

    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        line = raw.strip()
        while stack and indent <= stack[-1][0]:
            stack.pop()
        parent = stack[-1][1]

        if line.startswith("- "):
            item_text = line[2:].strip()
            if ":" in item_text and not item_text.startswith(("'", '"')):
                item_key, _, item_value = item_text.partition(":")
                value = {item_key.strip(): _coerce_scalar(item_value.strip()) if item_value.strip() else {}}
            else:
                value = _coerce_scalar(item_text)
            if not isinstance(parent, list):
                container, key = last_key_at_indent.get(indent - 2, (None, ""))
                if isinstance(container, dict) and key:
                    container[key] = []
                    parent = container[key]
                    stack.append((indent - 2, parent))
            if isinstance(parent, list):
                parent.append(value)
                if isinstance(value, dict):
                    stack.append((indent, value))
            continue

        key, _, raw_value = line.partition(":")
        key = key.strip()
        raw_value = raw_value.strip()
        if isinstance(parent, list):
            if parent and isinstance(parent[-1], dict):
                parent = parent[-1]
            else:
                continue
        if raw_value:
            parent[key] = _coerce_scalar(raw_value)
            last_key_at_indent[indent] = (parent, key)
        else:
            parent[key] = {}
            last_key_at_indent[indent] = (parent, key)
            stack.append((indent, parent[key]))
    return data


def load_yaml(path: Path) -> dict:
    if not path.exists():
        return {}
    text = path.read_text(encoding="utf-8")
    try:
        import yaml  # type: ignore
    except ImportError:
        return _minimal_yaml(text)
    loaded = yaml.safe_load(text)
    return loaded or {}


def deep_merge(base: dict, override: dict) -> dict:
    result = dict(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = deep_merge(result[key], value)
        else:
            result[key] = value
    return result


def load_config(config_path: str | None) -> dict:
    default_path = ROOT / "configs" / "default.yml"
    project_path = Path(config_path).expanduser() if config_path else ROOT / "configs" / "project.yml"
    return deep_merge(load_yaml(default_path), load_yaml(project_path))


def _model_list(model_type, values: list[dict]):
    allowed = {field.name for field in fields(model_type)}
    return [model_type(**{key: value for key, value in item.items() if key in allowed}) for item in values]


def load_report(path: Path) -> RadarReport:
    data = json.loads(path.read_text(encoding="utf-8"))
    data["technologies"] = _model_list(TechEntry, data.get("technologies", []))
    data["risky_deps"] = _model_list(TechEntry, data.get("risky_deps", []))
    data["golden_checks"] = _model_list(GoldenCheck, data.get("golden_checks", []))
    return RadarReport(**data)


def output_dir_for(repo_path: Path, config: dict) -> Path:
    configured = Path(config.get("output_dir", ".technology-radar")).expanduser()
    return configured if configured.is_absolute() else repo_path / configured


def print_summary(report: RadarReport) -> None:
    counts = {status: sum(1 for check in report.golden_checks if check.status == status) for status in ["PASS", "WARNING", "FAIL", "UNKNOWN"]}
    print("Bearing")
    print("=======")
    print(f"Repo: {report.repo_path}")
    print(f"Score: {report.golden_state_score}/100 ({report.golden_state_band})")
    print(f"Technologies: {len(report.technologies)}")
    print(f"Checks: PASS={counts['PASS']} WARNING={counts['WARNING']} FAIL={counts['FAIL']} UNKNOWN={counts['UNKNOWN']}")
    if report.risky_deps:
        print(f"Risky dependencies: {len(report.risky_deps)}")
    if report.secret_warnings:
        print(f"Secret warnings: {len(report.secret_warnings)}")


def run_scan(args: argparse.Namespace) -> int:
    repo = Path(args.repo).expanduser().resolve()
    config = load_config(args.config)
    report = scan(str(repo), config)
    print_summary(report)
    if not args.dry_run:
        out = output_dir_for(repo, config)
        previous_path = out / "technology-radar.json"
        previous = load_report(previous_path) if previous_path.exists() else None
        write_json(report, str(out))
        write_technology_radar_md(report, str(out))
        write_golden_state_md(report, str(out))
        write_dashboard_html(report, str(out))
        if args.diff and previous is not None:
            write_diff_md(compute_diff(report, previous), str(out))
    return 1 if any(check.status == "FAIL" for check in report.golden_checks) else 0


def run_golden(args: argparse.Namespace) -> int:
    repo = Path(args.repo).expanduser().resolve()
    config = load_config(args.config)
    report = scan(str(repo), config)
    print_summary(report)
    if not args.dry_run:
        write_golden_state_md(report, str(output_dir_for(repo, config)))
    return 1 if any(check.status == "FAIL" for check in report.golden_checks) else 0


def run_dashboard(args: argparse.Namespace) -> int:
    repo = Path(args.repo).expanduser().resolve()
    config = load_config(args.config)
    report = scan(str(repo), config)
    print_summary(report)
    if not args.dry_run:
        path = write_dashboard_html(report, str(output_dir_for(repo, config)))
        print(f"Dashboard: {path}")
    return 1 if any(check.status == "FAIL" for check in report.golden_checks) else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Point Bearing at a repo to generate technology inventory, Golden State, and diff reports.")
    subparsers = parser.add_subparsers(dest="command", required=True)
    for command in ("scan", "golden", "dashboard"):
        sub = subparsers.add_parser(command)
        sub.add_argument("--repo", default=".", help="Path to repository root")
        sub.add_argument("--config", default=str(ROOT / "configs" / "project.yml"), help="Path to project.yml")
        sub.add_argument("--dry-run", action="store_true", help="Print summary only, do not write files")
        if command == "scan":
            sub.add_argument("--diff", action="store_true", help="Compare with previous scan and write radar-diff.md")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "scan":
        return run_scan(args)
    if args.command == "dashboard":
        return run_dashboard(args)
    return run_golden(args)


if __name__ == "__main__":
    raise SystemExit(main())
