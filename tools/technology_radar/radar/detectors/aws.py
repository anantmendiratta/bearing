from __future__ import annotations

import ast
import inspect
import json
import re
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
TEXT_SUFFIXES = {".cfg", ".conf", ".env", ".ini", ".json", ".md", ".py", ".sh", ".toml", ".txt", ".yaml", ".yml"}
AWS_ENV_RE = re.compile(r"\b(AWS|S3|SES|SQS|SNS|LAMBDA|CLOUDFORMATION|DYNAMODB|EC2|ECS|ECR|IAM)_[A-Z0-9_]+\b")
AWS_CLI_RE = re.compile(r"\baws\s+(s3|ses|sqs|sns|lambda|cloudformation|dynamodb|ec2|ecs|ecr|iam)\b", re.IGNORECASE)
SERVERLESS_FILES = {"serverless.yml", "serverless.yaml"}
SAM_FILES = {"template.yml", "template.yaml", "samconfig.toml"}
CDK_FILES = {"cdk.json"}
SERVICE_NAMES = {
    "s3": "Amazon S3",
    "ses": "Amazon SES",
    "sqs": "Amazon SQS",
    "sns": "Amazon SNS",
    "lambda": "AWS Lambda",
    "dynamodb": "Amazon DynamoDB",
    "cloudformation": "AWS CloudFormation",
    "ec2": "Amazon EC2",
    "ecs": "Amazon ECS",
    "ecr": "Amazon ECR",
    "iam": "AWS IAM",
    "secretsmanager": "AWS Secrets Manager",
}
DEPENDENCY_HINTS = {
    "boto3": "AWS SDK for Python",
    "botocore": "AWS SDK Core",
    "django-storages": "Amazon S3",
    "django_ses": "Amazon SES",
    "django-ses": "Amazon SES",
}


def detect(repo_path: str, config: dict) -> list[TechEntry]:
    """Detect AWS SDK usage, service hints, and serverless IaC files."""
    root = Path(repo_path)
    if not root.exists():
        return []

    aws_evidence: dict[str, set[str]] = {}
    service_evidence: dict[str, set[str]] = {}
    serverless_evidence: dict[str, set[str]] = {}

    for path in _iter_files(root, config):
        rel = _rel(root, path)
        lower_name = path.name.lower()

        if lower_name in SERVERLESS_FILES:
            _add(serverless_evidence, "Serverless Framework", f"Serverless config: {rel}")
        elif lower_name in SAM_FILES and _looks_like_sam(_read_text(path)):
            _add(serverless_evidence, "AWS SAM", f"SAM/CloudFormation template: {rel}")
        elif lower_name in CDK_FILES or _has_cdk_dependency(path):
            _add(serverless_evidence, "AWS CDK", f"CDK config or dependency: {rel}")

        if path.name in {"Pipfile", "pyproject.toml", "requirements.txt", "requirements-dev.txt", "package.json"}:
            text = _read_text(path)
            for needle, label in DEPENDENCY_HINTS.items():
                if needle.lower() in text.lower():
                    _add(aws_evidence, label, f"Dependency `{needle}` in {rel}")

        if path.suffix == ".py":
            text = _read_text(path)
            if "boto3" in text or "botocore" in text:
                _add(aws_evidence, "AWS SDK for Python", f"boto3/botocore usage in {rel}")
                for service in _extract_boto3_services(text):
                    _add(service_evidence, SERVICE_NAMES.get(service, service), f"boto3 client/resource `{service}` in {rel}")
            for env_name in AWS_ENV_RE.findall(text):
                _add(aws_evidence, "AWS", f"AWS-style environment/config variable in {rel}")
        elif path.suffix.lower() in TEXT_SUFFIXES or path.name.startswith(".env"):
            text = _read_text(path)
            for match in AWS_CLI_RE.finditer(text):
                service = match.group(1).lower()
                _add(service_evidence, SERVICE_NAMES.get(service, service), f"AWS CLI `{service}` command in {rel}")
            if AWS_ENV_RE.search(text):
                _add(aws_evidence, "AWS", f"AWS-style environment/config variable in {rel}")
            for service, label in SERVICE_NAMES.items():
                if re.search(rf"\bAWS_{service.upper()}|\b{service.upper()}_", text):
                    _add(service_evidence, label, f"{service.upper()} configuration in {rel}")

    entries: list[TechEntry] = []
    if aws_evidence or service_evidence or serverless_evidence:
        entries.append(
            _entry(
                name="AWS",
                category="Cloud",
                confidence=0.9 if aws_evidence or service_evidence else 0.75,
                evidence=_flatten(aws_evidence)[:20],
                files=_files_from_evidence(root, aws_evidence),
                description="Amazon Web Services usage detected through SDKs, environment settings, commands, or IaC files.",
                tags=["cloud", "aws"],
            )
        )

    for label, evidence in sorted(service_evidence.items()):
        entries.append(
            _entry(
                name=label,
                category="Cloud",
                confidence=0.86,
                evidence=sorted(evidence)[:12],
                files=_files_from_lines(evidence),
                description=f"{label} usage detected.",
                tags=["cloud", "aws", "managed-service"],
            )
        )

    for label, evidence in sorted(serverless_evidence.items()):
        entries.append(
            _entry(
                name=label,
                category="Infrastructure",
                confidence=0.88,
                evidence=sorted(evidence)[:12],
                files=_files_from_lines(evidence),
                description=f"{label} configuration detected.",
                tags=["cloud", "aws", "iac"],
            )
        )

    return entries


def _extract_boto3_services(text: str) -> set[str]:
    services: set[str] = set()
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return services

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if not (
            isinstance(func, ast.Attribute)
            and func.attr in {"client", "resource"}
            and isinstance(func.value, ast.Name)
            and func.value.id == "boto3"
        ):
            continue
        if node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
            services.add(node.args[0].value.lower())
        for keyword in node.keywords:
            if keyword.arg == "service_name" and isinstance(keyword.value, ast.Constant) and isinstance(keyword.value.value, str):
                services.add(keyword.value.value.lower())
    return services


def _looks_like_sam(text: str) -> bool:
    return "AWS::Serverless" in text or "Transform: AWS::Serverless" in text or "AWS::Lambda::Function" in text


def _has_cdk_dependency(path: Path) -> bool:
    if path.name != "package.json":
        return False
    try:
        data = json.loads(_read_text(path))
    except json.JSONDecodeError:
        return False
    deps = {}
    for key in ("dependencies", "devDependencies"):
        value = data.get(key)
        if isinstance(value, dict):
            deps.update(value)
    return any(name == "aws-cdk" or name.startswith("aws-cdk-lib") or name.startswith("@aws-cdk/") for name in deps)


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


def _flatten(bucket: dict[str, set[str]]) -> list[str]:
    lines: list[str] = []
    for evidence in bucket.values():
        lines.extend(sorted(evidence))
    return lines


def _files_from_evidence(root: Path, bucket: dict[str, set[str]]) -> list[str]:
    del root
    return _files_from_lines(line for evidence in bucket.values() for line in evidence)


def _files_from_lines(lines: Any) -> list[str]:
    files: set[str] = set()
    for line in lines:
        match = re.search(r"\bin ([^`]+)$|: ([^`]+)$", str(line))
        if match:
            files.add((match.group(1) or match.group(2)).strip())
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
        "metadata": {"tags": kwargs.get("tags") or [], "detector": "aws"},
        "detector": "aws",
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
