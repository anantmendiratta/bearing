from __future__ import annotations

from dataclasses import asdict
from pathlib import Path

from .models import RadarReport, TechEntry


def _tech_key(entry: TechEntry) -> tuple[str, str]:
    return (entry.name.lower(), entry.category)


def compute_diff(current: RadarReport, previous: RadarReport) -> dict:
    current_map = {_tech_key(item): item for item in current.technologies}
    previous_map = {_tech_key(item): item for item in previous.technologies}
    new_keys = sorted(set(current_map) - set(previous_map))
    removed_keys = sorted(set(previous_map) - set(current_map))
    common_keys = sorted(set(current_map) & set(previous_map))

    current_secrets = {(item.get("file"), item.get("line"), item.get("pattern")): item for item in current.secret_warnings}
    previous_secrets = {(item.get("file"), item.get("line"), item.get("pattern")) for item in previous.secret_warnings}
    previous_risky = {_tech_key(item) for item in previous.risky_deps}
    previous_checks = {item.id: item.status for item in previous.golden_checks}

    return {
        "score_delta": current.golden_state_score - previous.golden_state_score,
        "new_technologies": [current_map[key] for key in new_keys],
        "removed_technologies": [previous_map[key] for key in removed_keys],
        "version_changes": [
            {"name": current_map[key].name, "from": previous_map[key].version, "to": current_map[key].version}
            for key in common_keys
            if previous_map[key].version != current_map[key].version
        ],
        "new_risky_deps": [item for item in current.risky_deps if _tech_key(item) not in previous_risky],
        "new_secret_warnings": [value for key, value in sorted(current_secrets.items()) if key not in previous_secrets],
        "new_ci_cd": [item for item in current.technologies if item.category == "ci_cd" and _tech_key(item) not in previous_map],
        "golden_state_changes": [
            {"id": item.id, "from_status": previous_checks[item.id], "to_status": item.status}
            for item in current.golden_checks
            if item.id in previous_checks and previous_checks[item.id] != item.status
        ],
    }


def write_diff_md(diff: dict, output_dir: str) -> str:
    out = Path(output_dir).expanduser()
    out.mkdir(parents=True, exist_ok=True)
    path = out / "radar-diff.md"
    delta = diff.get("score_delta", 0)
    delta_text = f"+{delta} 🟢" if delta > 0 else f"{delta} 🔴" if delta < 0 else "0 (unchanged)"
    lines = ["# Bearing Diff", "", f"- Score delta: **{delta_text}**", ""]

    sections = [
        ("New Technologies", "new_technologies"),
        ("Removed Technologies", "removed_technologies"),
        ("New Risky Dependencies", "new_risky_deps"),
        ("New CI/CD", "new_ci_cd"),
    ]
    for title, key in sections:
        items = diff.get(key, [])
        if not items:
            continue
        lines.extend([f"## {title}", ""])
        for item in items:
            if isinstance(item, TechEntry):
                lines.append(f"- {item.name} ({item.category}) {item.version}")
            else:
                lines.append(f"- {item}")
        lines.append("")

    if diff.get("version_changes"):
        lines.extend(["## Version Changes", ""])
        for item in diff["version_changes"]:
            lines.append(f"- {item['name']}: `{item['from']}` -> `{item['to']}`")
        lines.append("")

    if diff.get("new_secret_warnings"):
        lines.extend(["## New Secret Warnings", ""])
        for item in diff["new_secret_warnings"]:
            lines.append(f"- {item.get('file')}:{item.get('line')} `{item.get('pattern')}`")
        lines.append("")

    if diff.get("golden_state_changes"):
        lines.extend(["## Golden State Changes", ""])
        for item in diff["golden_state_changes"]:
            lines.append(f"- {item['id']}: `{item['from_status']}` -> `{item['to_status']}`")
        lines.append("")

    path.write_text("\n".join(lines).rstrip() + "\n", encoding="utf-8")
    return str(path)
