# Bearing

Point Bearing at any repo and get a full technology inventory, an engineering standards report, and a diff against your last scan. No external APIs. No cloud. Just a clear read on where your codebase actually stands.

Bearing is a repo-local CLI that scans a project and generates living technical documentation plus Golden State engineering standards reports. The name is a navigation term: it tells you your current position through the technology inventory, whether you are on course through Golden State, and gives you a bearing to follow through recommendations.

## Requirements

- Python 3.9+
- Optional: PyYAML for richer YAML parsing
- Optional: Jinja2 for template rendering

Install optional dependencies:

```bash
pip install pyyaml jinja2
```

The tool never installs dependencies by itself. If optional packages are missing, it falls back to stdlib-only parsing and rendering.

## Usage

Run a full scan:

```bash
python tools/technology_radar/cli.py scan --repo . --config tools/technology_radar/configs/project.yml
```

Run a full scan and compare with the previous JSON output:

```bash
python tools/technology_radar/cli.py scan --repo . --config tools/technology_radar/configs/project.yml --diff
```

Run only the Golden State report:

```bash
python tools/technology_radar/cli.py golden --repo . --config tools/technology_radar/configs/project.yml
```

Generate a dependency-free static HTML dashboard from the current scan:

```bash
python tools/technology_radar/cli.py dashboard --repo . --config tools/technology_radar/configs/project.yml
```

Use `--dry-run` to print the compact summary without writing files.

## Output Files

By default, output is written to `.technology-radar/` under the scanned repository.

- `technology-radar.json`: machine-readable scan result.
- `technology-radar.prev.json`: previous JSON result, kept when a new JSON report is written.
- `TECHNOLOGY_RADAR.md`: human-readable technology inventory.
- `GOLDEN_STATE_REPORT.md`: engineering standards report with score, status, evidence, and recommendations.
- `index.html`: dependency-free static dashboard generated from the current scan.
- `radar-diff.md`: optional diff output when `--diff` is used and a previous scan exists.

## Adapting For A New Project

Edit `tools/technology_radar/configs/project.yml`:

- Fill `project.name`, `project.owner`, and `project.description`.
- Add known risky dependencies under `risky_packages`.
- Override Golden State check weights under `golden_state.weights`.
- Skip irrelevant checks under `golden_state.skip`.
- Change `output_dir` if reports should be written somewhere else.

## Adding A Detector

1. Add a new file under `radar/detectors/` with:

   ```python
   def detect(repo_path: str, config: dict) -> list[TechEntry]:
       ...
   ```

2. Register the detector in `DETECTOR_ORDER` in `radar/scanner.py` and export it from `radar/detectors/__init__.py`.

## Adding A Golden State Check

1. Add the check metadata and default weight in `radar/standards/golden_state.py`.
2. Implement a function that returns one `GoldenCheck`.
3. Add it to the `run_checks()` sequence so scoring includes it.

## Limitations

- **Version detection**: Extracted from manifest files only. Transitive dependencies,
  monorepo workspace packages, and dynamically resolved versions are not detected.

- **Confidence scoring**: "high" = found in manifest. "medium" = found in imports or
  config files. "low" = found only in comments or docs. This is not a CVE scanner.

- **Golden State quality**: Checks detect presence, not quality. A README with one line
  passes the README check. Pair with human review for meaningful standards enforcement.

- **Secret detection**: Regex heuristics only — false positives are expected.
  Complement with git-secrets or trufflehog for production-grade secret scanning.

- **Binary and generated files**: The tool skips binary files and respects exclude_paths.
  Generated files (migrations, compiled assets) may produce noisy results.

- **Monorepos**: Designed for single-service repositories. Monorepos with multiple
  package.json or requirements.txt files will aggregate results from all packages.
