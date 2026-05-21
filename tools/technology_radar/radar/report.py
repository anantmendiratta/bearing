from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path

from .models import GoldenCheck, RadarReport, TechEntry


SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}
STATUS_EMOJI = {"green": "🟢", "amber": "🟠", "red": "🔴"}


def _ensure_dir(output_dir: str) -> Path:
    path = Path(output_dir).expanduser()
    path.mkdir(parents=True, exist_ok=True)
    return path


def _template_dir() -> Path:
    return Path(__file__).resolve().parent / "templates"


def _render_template(name: str, **context: object) -> str | None:
    try:
        from jinja2 import Environment, FileSystemLoader  # type: ignore
    except ImportError:
        return None
    env = Environment(loader=FileSystemLoader(str(_template_dir())), autoescape=False, trim_blocks=True, lstrip_blocks=True)
    return env.get_template(name).render(**context)


def _category_groups(technologies: list[TechEntry]) -> dict[str, list[TechEntry]]:
    grouped: dict[str, list[TechEntry]] = {}
    for tech in sorted(technologies, key=lambda item: (item.category, item.name.lower())):
        grouped.setdefault(tech.category, []).append(tech)
    return grouped


def _sorted_checks(checks: list[GoldenCheck]) -> list[GoldenCheck]:
    return sorted(checks, key=lambda item: (item.category, SEVERITY_ORDER.get(item.severity, 9), item.id))


def write_json(report: RadarReport, output_dir: str) -> str:
    out = _ensure_dir(output_dir)
    path = out / "technology-radar.json"
    previous = out / "technology-radar.prev.json"
    payload = asdict(report)
    if path.exists():
        try:
            existing_payload = json.loads(path.read_text(encoding="utf-8"))
            existing_without_time = dict(existing_payload)
            payload_without_time = dict(payload)
            existing_without_time.pop("scan_time", None)
            payload_without_time.pop("scan_time", None)
            if existing_without_time == payload_without_time:
                payload["scan_time"] = existing_payload.get("scan_time", payload["scan_time"])
                report.scan_time = payload["scan_time"]
        except (OSError, json.JSONDecodeError):
            pass
    if path.exists():
        if previous.exists():
            previous.unlink()
        path.rename(previous)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return str(path)


def write_technology_radar_md(report: RadarReport, output_dir: str) -> str:
    out = _ensure_dir(output_dir)
    path = out / "TECHNOLOGY_RADAR.md"
    technologies = sorted(report.technologies, key=lambda item: (item.category, item.name.lower()))
    grouped = _category_groups(technologies)
    rendered = _render_template("technology_radar.md.j2", report=report, technologies=technologies, grouped=grouped)
    if rendered is None:
        lines = [
            "# Bearing Technology Inventory",
            "",
            f"- Scan time: `{report.scan_time}`",
            f"- Golden State: **{report.golden_state_score}/100** ({report.golden_state_band})",
            f"- Technologies detected: **{len(report.technologies)}**",
            f"- Secret warnings: **{len(report.secret_warnings)}**",
            "",
            "## Summary",
            "",
            "| Category | Count |",
            "|---|---:|",
        ]
        for category, items in grouped.items():
            lines.append(f"| {category} | {len(items)} |")
        lines.extend(["", "## Technologies", ""])
        for category, items in grouped.items():
            lines.extend([f"### {category}", "", "| Name | Version | Confidence | Risky | Sources | Notes |", "|---|---|---|---|---|---|"])
            for item in items:
                sources = ", ".join(sorted(item.source_files))
                lines.append(f"| {item.name} | {item.version or ''} | {item.confidence} | {'yes' if item.risky else 'no'} | {sources} | {item.notes} |")
            lines.append("")
        if report.risky_deps:
            lines.extend(["## Risky Dependencies", ""])
            for item in sorted(report.risky_deps, key=lambda dep: dep.name.lower()):
                lines.append(f"- **{item.name}** {item.version}: {item.notes}")
            lines.append("")
        lines.extend(["## Secret Warnings", "", f"{len(report.secret_warnings)} warning(s). Matched values are never stored."])
        for warning in report.secret_warnings:
            lines.append(f"- {warning.get('file')}:{warning.get('line')} `{warning.get('pattern')}`")
        rendered = "\n".join(lines) + "\n"
    path.write_text(rendered, encoding="utf-8")
    return str(path)


def write_golden_state_md(report: RadarReport, output_dir: str) -> str:
    out = _ensure_dir(output_dir)
    path = out / "GOLDEN_STATE_REPORT.md"
    checks = _sorted_checks(report.golden_checks)
    categories = sorted({check.category for check in checks})
    counts = {status: sum(1 for check in checks if check.status == status) for status in ["PASS", "WARNING", "FAIL", "UNKNOWN"]}
    rendered = _render_template("golden_state_report.md.j2", report=report, checks=checks, categories=categories, counts=counts, emoji=STATUS_EMOJI.get(report.golden_state_band, ""))
    if rendered is None:
        lines = [
            "# Golden State Report",
            "",
            f"{STATUS_EMOJI.get(report.golden_state_band, '')} **{report.golden_state_score}/100** ({report.golden_state_band})",
            "",
            "| Status | Count |",
            "|---|---:|",
        ]
        for status in ["PASS", "WARNING", "FAIL", "UNKNOWN"]:
            lines.append(f"| {status} | {counts[status]} |")
        for category in categories:
            lines.extend(["", f"## {category}", ""])
            for check in [item for item in checks if item.category == category]:
                lines.append(f"### {check.status}: {check.name}")
                lines.append(f"- Severity: {check.severity}")
                if check.evidence:
                    lines.append(f"- Evidence: {', '.join(check.evidence)}")
                if check.status in {"FAIL", "WARNING", "UNKNOWN"} and check.recommendation:
                    lines.append(f"- Recommendation: {check.recommendation}")
                lines.append("")
        rendered = "\n".join(lines).rstrip() + "\n"
    path.write_text(rendered, encoding="utf-8")
    return str(path)


def write_dashboard_html(report: RadarReport, output_dir: str) -> str:
    out = _ensure_dir(output_dir)
    path = out / "index.html"
    payload = _dashboard_payload(report, out)
    dashboard_json = json.dumps(payload, sort_keys=True).replace("</", "<\\/")
    rendered = _render_template("dashboard.html.j2", dashboard_json=dashboard_json, generated_at=report.scan_time)
    if rendered is None:
        rendered = _render_dashboard_without_jinja(dashboard_json, report.scan_time)
    path.write_text(rendered, encoding="utf-8")
    return str(path)


def _dashboard_payload(report: RadarReport, output_dir: Path | None = None) -> dict:
    checks = _sorted_checks(report.golden_checks)
    technologies = sorted(report.technologies, key=lambda item: (item.category, item.name.lower(), item.version))
    status_counts = {status: sum(1 for check in checks if check.status == status) for status in ["PASS", "WARNING", "FAIL", "UNKNOWN"]}
    check_category_counts = {category: sum(1 for check in checks if check.category == category) for category in sorted({check.category for check in checks})}
    tech_category_counts = {category: sum(1 for tech in technologies if tech.category == category) for category in sorted({tech.category for tech in technologies})}
    checks_dicts = [asdict(check) for check in checks]
    tech_dicts = [asdict(tech) for tech in technologies]
    risky_dicts = [asdict(tech) for tech in sorted(report.risky_deps, key=lambda item: (item.category, item.name.lower()))]
    secret_warnings = [
        {
            "file": str(warning.get("file", "")),
            "line": int(warning.get("line", 0) or 0),
            "pattern": str(warning.get("pattern", "")),
            "value_redacted": bool(warning.get("value_redacted", True)),
        }
        for warning in sorted(report.secret_warnings, key=lambda item: (str(item.get("file", "")), int(item.get("line", 0) or 0), str(item.get("pattern", ""))))
    ]
    score_delta = _previous_score_delta(report, output_dir)
    return {
        "schema_version": report.schema_version,
        "scan_time": report.scan_time,
        "repo_path": report.repo_path,
        "golden_state_score": report.golden_state_score,
        "golden_state_band": report.golden_state_band,
        "score_delta": score_delta,
        "status_counts": status_counts,
        "check_category_counts": check_category_counts,
        "tech_category_counts": tech_category_counts,
        "repo_summary": _repo_summary(report, technologies),
        "next_actions": _next_actions(checks),
        "standards_by_category": _standards_by_category(checks),
        "evidence_index": _evidence_index(checks_dicts, tech_dicts, secret_warnings),
        "golden_checks": checks_dicts,
        "technologies": tech_dicts,
        "risky_deps": risky_dicts,
        "secret_warnings": secret_warnings,
    }


def _previous_score_delta(report: RadarReport, output_dir: Path | None) -> int | None:
    if output_dir is None:
        return None
    previous_path = output_dir / "technology-radar.prev.json"
    if not previous_path.exists():
        return None
    try:
        previous = json.loads(previous_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    previous_score = previous.get("golden_state_score")
    if not isinstance(previous_score, int):
        return None
    return report.golden_state_score - previous_score


def _repo_summary(report: RadarReport, technologies: list[TechEntry]) -> dict:
    def names_for(category: str, limit: int = 4) -> list[str]:
        return [tech.name for tech in technologies if tech.category == category][:limit]

    return {
        "name": Path(report.repo_path).name,
        "path": report.repo_path,
        "language": names_for("language", 2),
        "runtime": names_for("runtime", 3),
        "frameworks": names_for("backend_framework", 5),
        "datastores": names_for("database", 5),
        "caches": names_for("cache", 3),
        "cloud": names_for("cloud_service", 5),
        "ci_cd": names_for("ci_cd", 4),
        "package_managers": names_for("package_manager", 4),
    }


def _next_actions(checks: list[GoldenCheck], limit: int = 6) -> list[dict]:
    status_rank = {"FAIL": 0, "WARNING": 1, "UNKNOWN": 2, "PASS": 3}
    severity_rank = {"high": 0, "medium": 1, "low": 2}
    actionable = [check for check in checks if check.status in {"FAIL", "WARNING", "UNKNOWN"}]
    ordered = sorted(actionable, key=lambda check: (status_rank.get(check.status, 9), severity_rank.get(check.severity, 9), -check.weight, check.category, check.id))
    return [
        {
            "id": check.id,
            "name": check.name,
            "category": check.category,
            "status": check.status,
            "severity": check.severity,
            "weight": check.weight,
            "evidence_count": len(check.evidence),
            "recommendation": check.recommendation,
        }
        for check in ordered[:limit]
    ]


def _standards_by_category(checks: list[GoldenCheck]) -> list[dict]:
    grouped: dict[str, list[GoldenCheck]] = {}
    for check in checks:
        grouped.setdefault(check.category, []).append(check)
    categories = []
    for category in sorted(grouped):
        items = grouped[category]
        categories.append(
            {
                "category": category,
                "total": len(items),
                "pass": sum(1 for check in items if check.status == "PASS"),
                "warning": sum(1 for check in items if check.status == "WARNING"),
                "fail": sum(1 for check in items if check.status == "FAIL"),
                "unknown": sum(1 for check in items if check.status == "UNKNOWN"),
                "checks": [check.id for check in items],
            }
        )
    return categories


def _evidence_index(checks: list[dict], technologies: list[dict], secret_warnings: list[dict]) -> list[dict]:
    evidence: dict[str, dict] = {}
    for check in checks:
        for item in check.get("evidence", []):
            record = evidence.setdefault(str(item), {"source": str(item), "checks": [], "technologies": [], "secret_warnings": []})
            record["checks"].append(check.get("id", ""))
    for tech in technologies:
        for item in tech.get("source_files", []):
            record = evidence.setdefault(str(item), {"source": str(item), "checks": [], "technologies": [], "secret_warnings": []})
            record["technologies"].append(tech.get("name", ""))
    for warning in secret_warnings:
        source = f"{warning.get('file', '')}:{warning.get('line', '')}"
        record = evidence.setdefault(source, {"source": source, "checks": [], "technologies": [], "secret_warnings": []})
        record["secret_warnings"].append(warning.get("pattern", ""))
    return sorted(evidence.values(), key=lambda item: item["source"])


def _render_dashboard_without_jinja(dashboard_json: str, generated_at: str) -> str:
    template = _template_dir() / "dashboard.html.j2"
    try:
        text = template.read_text(encoding="utf-8")
    except OSError:
        return _dashboard_html_shell(dashboard_json, generated_at)
    return text.replace("{{ dashboard_json }}", dashboard_json).replace("{{ generated_at }}", generated_at)


def _dashboard_html_shell(dashboard_json: str, generated_at: str) -> str:
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Bearing Dashboard</title>
  <style>
    :root {{
      --bg: #f6f7f9;
      --panel: #ffffff;
      --text: #17202a;
      --muted: #667085;
      --line: #d9dee7;
      --green: #0f8a5f;
      --amber: #b86e00;
      --red: #b42318;
      --blue: #2563eb;
    }}
    * {{ box-sizing: border-box; }}
    body {{ margin: 0; font: 14px/1.45 -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; color: var(--text); background: var(--bg); }}
    header {{ padding: 28px 32px 18px; background: #101828; color: white; }}
    header h1 {{ margin: 0 0 6px; font-size: 26px; }}
    header p {{ margin: 0; color: #cdd5df; overflow-wrap: anywhere; }}
    main {{ padding: 24px 32px 40px; max-width: 1440px; margin: 0 auto; }}
    .grid {{ display: grid; gap: 16px; }}
    .cards {{ grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); margin-bottom: 22px; }}
    .card, section {{ background: var(--panel); border: 1px solid var(--line); border-radius: 8px; }}
    .card {{ padding: 16px; }}
    .label {{ color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: .04em; }}
    .metric {{ margin-top: 6px; font-size: 30px; font-weight: 700; }}
    section {{ margin: 18px 0; padding: 18px; }}
    h2 {{ margin: 0 0 14px; font-size: 18px; }}
    .controls {{ display: flex; flex-wrap: wrap; gap: 10px; margin: 0 0 14px; }}
    select, input[type="search"] {{ min-height: 36px; border: 1px solid var(--line); border-radius: 6px; padding: 6px 10px; background: white; color: var(--text); }}
    label.toggle {{ display: inline-flex; align-items: center; gap: 8px; color: var(--muted); }}
    table {{ width: 100%; border-collapse: collapse; }}
    th, td {{ padding: 10px 8px; border-bottom: 1px solid var(--line); text-align: left; vertical-align: top; }}
    th {{ font-size: 12px; color: var(--muted); text-transform: uppercase; }}
    td {{ overflow-wrap: anywhere; }}
    .pill {{ display: inline-block; border-radius: 999px; padding: 3px 8px; font-size: 12px; font-weight: 700; }}
    .PASS, .green {{ background: #dcfae6; color: var(--green); }}
    .WARNING, .amber {{ background: #fef0c7; color: var(--amber); }}
    .FAIL, .red {{ background: #fee4e2; color: var(--red); }}
    .UNKNOWN {{ background: #eef2f6; color: #475467; }}
    details {{ border: 1px solid var(--line); border-radius: 8px; padding: 12px; margin: 10px 0; background: white; }}
    summary {{ cursor: pointer; font-weight: 700; }}
    .meta {{ color: var(--muted); font-size: 13px; margin-top: 6px; }}
    ul {{ margin: 8px 0 0; padding-left: 20px; }}
    .empty {{ color: var(--muted); padding: 10px 0; }}
  </style>
</head>
<body>
  <header>
    <h1>Bearing Dashboard</h1>
    <p id="repo"></p>
    <p>Generated at {generated_at}</p>
  </header>
  <main>
    <div class="grid cards" id="cards"></div>
    <section>
      <h2>Golden State</h2>
      <div class="controls">
        <select id="check-status"></select>
        <select id="check-category"></select>
      </div>
      <div id="checks"></div>
    </section>
    <section>
      <h2>Technologies</h2>
      <div class="controls">
        <select id="tech-category"></select>
        <input id="tech-search" type="search" placeholder="Search technologies">
        <label class="toggle"><input id="risky-only" type="checkbox"> Risky only</label>
      </div>
      <div id="tech-table"></div>
    </section>
    <section>
      <h2>Risky Dependencies</h2>
      <div id="risky"></div>
    </section>
    <section>
      <h2>Secret Warnings</h2>
      <div id="secrets"></div>
    </section>
  </main>
  <script id="dashboard-data" type="application/json">{dashboard_json}</script>
  <script>
    const data = JSON.parse(document.getElementById('dashboard-data').textContent);
    const text = (value) => value === undefined || value === null || value === '' ? '—' : String(value);
    const byId = (id) => document.getElementById(id);
    const el = (tag, className, value) => {{
      const node = document.createElement(tag);
      if (className) node.className = className;
      if (value !== undefined) node.textContent = value;
      return node;
    }};
    const options = (select, values, label) => {{
      select.innerHTML = '';
      select.appendChild(new Option(label, ''));
      values.forEach((value) => select.appendChild(new Option(value, value)));
    }};
    const pill = (value) => el('span', 'pill ' + value, value);

    function renderCards() {{
      byId('repo').textContent = data.repo_path;
      const cards = [
        ['Golden State', data.golden_state_score + '/100'],
        ['Band', data.golden_state_band],
        ['Technologies', data.technologies.length],
        ['Checks Failing', data.status_counts.FAIL || 0],
        ['Secret Warnings', data.secret_warnings.length],
      ];
      const root = byId('cards');
      root.innerHTML = '';
      cards.forEach(([label, metric]) => {{
        const card = el('div', 'card');
        card.appendChild(el('div', 'label', label));
        card.appendChild(el('div', 'metric', metric));
        root.appendChild(card);
      }});
    }}

    function renderChecks() {{
      const status = byId('check-status').value;
      const category = byId('check-category').value;
      const root = byId('checks');
      root.innerHTML = '';
      const checks = data.golden_checks.filter((check) => (!status || check.status === status) && (!category || check.category === category));
      if (!checks.length) {{
        root.appendChild(el('div', 'empty', 'No checks match the current filters.'));
        return;
      }}
      checks.forEach((check) => {{
        const detail = el('details');
        if (check.status === 'FAIL' || check.status === 'WARNING') detail.open = true;
        const summary = el('summary');
        summary.appendChild(pill(check.status));
        summary.appendChild(document.createTextNode(' ' + check.name));
        detail.appendChild(summary);
        detail.appendChild(el('div', 'meta', check.category + ' • ' + check.severity + ' • weight ' + check.weight));
        if (check.evidence.length) {{
          const list = el('ul');
          check.evidence.forEach((item) => list.appendChild(el('li', '', item)));
          detail.appendChild(list);
        }}
        if (check.recommendation) detail.appendChild(el('p', 'meta', check.recommendation));
        root.appendChild(detail);
      }});
    }}

    function renderTechnologies() {{
      const category = byId('tech-category').value;
      const search = byId('tech-search').value.toLowerCase();
      const riskyOnly = byId('risky-only').checked;
      const items = data.technologies.filter((tech) => {{
        const searchable = [tech.name, tech.category, tech.version, tech.notes].join(' ').toLowerCase();
        return (!category || tech.category === category) && (!search || searchable.includes(search)) && (!riskyOnly || tech.risky);
      }});
      byId('tech-table').innerHTML = table(['Name', 'Category', 'Version', 'Confidence', 'Risky', 'Sources'], items.map((tech) => [
        tech.name, tech.category, tech.version, tech.confidence, tech.risky ? 'yes' : 'no', tech.source_files.join(', ')
      ]));
    }}

    function table(headers, rows) {{
      if (!rows.length) return '<div class="empty">No rows match the current filters.</div>';
      const safe = (value) => {{
        const span = document.createElement('span');
        span.textContent = text(value);
        return span.innerHTML;
      }};
      return '<table><thead><tr>' + headers.map((h) => '<th>' + safe(h) + '</th>').join('') + '</tr></thead><tbody>' +
        rows.map((row) => '<tr>' + row.map((cell) => '<td>' + safe(cell) + '</td>').join('') + '</tr>').join('') +
        '</tbody></table>';
    }}

    function renderSimplePanels() {{
      byId('risky').innerHTML = table(['Name', 'Category', 'Version', 'Sources'], data.risky_deps.map((tech) => [tech.name, tech.category, tech.version, tech.source_files.join(', ')]));
      byId('secrets').innerHTML = table(['File', 'Line', 'Pattern', 'Value Redacted'], data.secret_warnings.map((warning) => [warning.file, warning.line, warning.pattern, warning.value_redacted ? 'yes' : 'yes']));
    }}

    options(byId('check-status'), ['PASS', 'WARNING', 'FAIL', 'UNKNOWN'], 'All statuses');
    options(byId('check-category'), Object.keys(data.check_category_counts), 'All check categories');
    options(byId('tech-category'), Object.keys(data.tech_category_counts), 'All technology categories');
    ['check-status', 'check-category'].forEach((id) => byId(id).addEventListener('change', renderChecks));
    ['tech-category', 'tech-search', 'risky-only'].forEach((id) => byId(id).addEventListener('input', renderTechnologies));
    ['tech-category', 'risky-only'].forEach((id) => byId(id).addEventListener('change', renderTechnologies));
    renderCards();
    renderChecks();
    renderTechnologies();
    renderSimplePanels();
  </script>
</body>
</html>
"""
