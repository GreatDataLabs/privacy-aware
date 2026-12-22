from __future__ import annotations

from pathlib import Path

AUTHORED_ROOTS = ("src", "docs", "examples", "benchmarks", "specification")
AUTHORED_SUFFIXES = {".html", ".md", ".py", ".toml", ".yaml", ".yml"}
ROOT_FILES = (
    "CHANGELOG.md",
    "CONTRIBUTING.md",
    "GOVERNANCE.md",
    "IMPLEMENTATION_STATUS.md",
    "ISSUES.md",
    "MAINTAINERS.md",
    "README.md",
    "ROADMAP.md",
    "SECURITY.md",
    "pyproject.toml",
)


def test_authored_repository_text_does_not_use_em_dash() -> None:
    repository = Path(__file__).resolve().parents[2]
    paths = [repository / name for name in ROOT_FILES]
    for directory in AUTHORED_ROOTS:
        paths.extend(
            path
            for path in (repository / directory).rglob("*")
            if path.is_file() and path.suffix.lower() in AUTHORED_SUFFIXES
        )

    offenders = [
        str(path.relative_to(repository))
        for path in paths
        if "\N{EM DASH}" in path.read_text(encoding="utf-8")
    ]
    assert offenders == [], f"Replace em dashes in authored text: {offenders}"
