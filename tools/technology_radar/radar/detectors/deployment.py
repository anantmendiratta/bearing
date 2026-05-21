"""Deployment and infrastructure technology detector."""

from __future__ import annotations

from typing import Any

from . import TechEntry, iter_files, make_entry, read_text, relative_path


DEPLOYMENT_FILES = {
    "dockerfile": ("Docker", 0.95),
    "docker-compose.yml": ("Docker Compose", 0.95),
    "docker-compose.yaml": ("Docker Compose", 0.95),
    "compose.yml": ("Docker Compose", 0.9),
    "compose.yaml": ("Docker Compose", 0.9),
    "procfile": ("Heroku", 0.85),
    "app.yaml": ("Google App Engine", 0.8),
    "app.yml": ("Google App Engine", 0.8),
    "vercel.json": ("Vercel", 0.95),
    "netlify.toml": ("Netlify", 0.95),
    "render.yaml": ("Render", 0.95),
    "render.yml": ("Render", 0.95),
    "fly.toml": ("Fly.io", 0.95),
    "serverless.yml": ("Serverless Framework", 0.95),
    "serverless.yaml": ("Serverless Framework", 0.95),
    "pm2.config.js": ("PM2", 0.85),
    "ecosystem.config.js": ("PM2", 0.85),
}

TEXT_PATTERNS = {
    "Kubernetes": ("apiVersion:", "kind: deployment", "kind: service", "kind: ingress"),
    "Terraform": ("terraform {", "provider \"", "resource \""),
    "AWS CloudFormation": ("AWSTemplateFormatVersion", "AWS::"),
    "AWS CDK": ("aws-cdk-lib", "@aws-cdk/"),
    "Ansible": ("hosts:", "tasks:", "ansible"),
}

SUFFIXES = (".yml", ".yaml", ".tf", ".tf.json", ".json", ".toml", ".js", ".ts")


def detect(repo_path: str, config: dict[str, Any]) -> list[TechEntry]:
    """Detect deployment, hosting, and infrastructure tooling."""

    evidence: dict[str, list[str]] = {}
    confidence: dict[str, float] = {}

    deployment_names = {name.lower() for name in DEPLOYMENT_FILES}
    for path in iter_files(repo_path, config, names=deployment_names):
        rel = relative_path(path, repo_path)
        name, score = DEPLOYMENT_FILES[path.name.lower()]
        evidence.setdefault(name, []).append(rel)
        confidence[name] = max(confidence.get(name, 0), score)

    for path in iter_files(repo_path, config, suffixes=SUFFIXES):
        rel = relative_path(path, repo_path)
        lower_name = path.name.lower()
        text = read_text(path)
        lower_text = text.lower()

        if lower_name.endswith(".tf"):
            evidence.setdefault("Terraform", []).append(rel)
            confidence["Terraform"] = max(confidence.get("Terraform", 0), 0.95)

        for tech_name, needles in TEXT_PATTERNS.items():
            if any(needle.lower() in lower_text for needle in needles):
                evidence.setdefault(tech_name, []).append(rel)
                confidence[tech_name] = max(confidence.get(tech_name, 0), 0.75)

        if ".github/workflows/" in path.as_posix():
            if any(token in lower_text for token in ("kubectl", "helm ", "helmfile")):
                evidence.setdefault("Kubernetes Deployment", []).append(rel)
                confidence["Kubernetes Deployment"] = 0.85
            if any(token in lower_text for token in ("aws-actions/", "aws ", "amazon-ecs")):
                evidence.setdefault("AWS Deployment", []).append(rel)
                confidence["AWS Deployment"] = 0.8
            if "azure/" in lower_text or "az " in lower_text:
                evidence.setdefault("Azure Deployment", []).append(rel)
                confidence["Azure Deployment"] = 0.8
            if "google-github-actions/" in lower_text or "gcloud " in lower_text:
                evidence.setdefault("Google Cloud Deployment", []).append(rel)
                confidence["Google Cloud Deployment"] = 0.8

    return [
        make_entry(
            name,
            "Deployment",
            paths,
            confidence=confidence.get(name, 0.75),
            metadata={"detector": "deployment"},
        )
        for name, paths in sorted(evidence.items())
    ]

