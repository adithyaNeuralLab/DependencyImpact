"""Automated migration code generation, unified diffs, and approval-gated patching."""

from __future__ import annotations

import difflib
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .models import ApiChangeKind, CompatibilityReport, ImpactFinding


@dataclass
class FilePatch:
    """Proposed migration patch for a single source or manifest file."""

    file_path: str
    original_content: str
    updated_content: str
    unified_diff: str
    applied_findings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "file_path": self.file_path,
            "unified_diff": self.unified_diff,
            "applied_findings": self.applied_findings,
        }


@dataclass
class MigrationPlan:
    """Collection of file patches, config updates, and a standalone migration script."""

    project_root: str
    patches: list[FilePatch] = field(default_factory=list)
    config_changes: list[dict[str, str]] = field(default_factory=list)
    migration_script: str = ""
    manual_review_items: list[dict[str, Any]] = field(default_factory=list)

    @property
    def combined_diff(self) -> str:
        return "\n".join(p.unified_diff for p in self.patches if p.unified_diff)

    def to_dict(self) -> dict[str, Any]:
        return {
            "project_root": self.project_root,
            "patches": [p.to_dict() for p in self.patches],
            "config_changes": self.config_changes,
            "manual_review_items": self.manual_review_items,
            "combined_diff": self.combined_diff,
        }


def _apply_finding_to_line(line: str, finding: ImpactFinding) -> str | None:
    """Attempt deterministic AST/regex line-level rewrite for a finding."""
    if finding.replacement_snippet and finding.code_snippet:
        if finding.code_snippet.strip() in line:
            indent = line[: len(line) - len(line.lstrip())]
            return f"{indent}{finding.replacement_snippet.strip()}"

    # Handle `from pydantic import BaseSettings` or `from pydantic import BaseModel, BaseSettings`
    if finding.symbol == "pydantic.BaseSettings" and "BaseSettings" in line:
        if re.search(r"from\s+pydantic\s+import\s+BaseSettings\s*$", line.strip()):
            indent = line[: len(line) - len(line.lstrip())]
            return f"{indent}from pydantic_settings import BaseSettings"
        if re.search(r"from\s+pydantic\s+import\s+.*\bBaseSettings\b", line):
            indent = line[: len(line) - len(line.lstrip())]
            cleaned = re.sub(r",?\s*\bBaseSettings\b\s*,?", lambda m: ", " if m.group(0).startswith(",") and m.group(0).endswith(",") else "", line)
            cleaned = re.sub(r"\s+,\s+", ", ", cleaned).rstrip(", ")
            return f"{cleaned}\n{indent}from pydantic_settings import BaseSettings"

    # Handle `BaseModel.dict` -> `model_dump`, `.json(` -> `.model_dump_json(`, etc.
    short_old = finding.symbol.rsplit(".", 1)[-1]
    if finding.change_kind in (ApiChangeKind.DEPRECATED, ApiChangeKind.RENAMED):
        # Extract replacement token if present in suggested_fix
        m = re.search(r"with\s+[`'\"]\.?([A-Za-z_][A-Za-z0-9_.]*)", finding.suggested_fix)
        if m:
            rep = m.group(1).split("(")[0].rsplit(".", 1)[-1]
            if rep and rep != short_old:
                updated = re.sub(rf"\b{re.escape(short_old)}\b", rep, line)
                if updated != line:
                    return updated
    return None


def generate_migration_plan(
    report: CompatibilityReport,
    project_root: str | Path | None = None,
) -> MigrationPlan:
    """Generate unified diff patches, config suggestions, and a migration script."""
    root = Path(project_root or report.project_root).resolve()
    plan = MigrationPlan(project_root=str(root))

    # Group findings by relative file path
    by_file: dict[str, list[ImpactFinding]] = {}
    for f in report.findings:
        by_file.setdefault(f.file_path, []).append(f)

    for rel_path, file_findings in sorted(by_file.items()):
        abs_path = root / rel_path
        if not abs_path.is_file():
            continue
        try:
            orig_text = abs_path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue

        lines = orig_text.splitlines()
        new_lines = list(lines)
        applied: list[str] = []

        for finding in sorted(file_findings, key=lambda x: x.line):
            idx = finding.line - 1
            if 0 <= idx < len(new_lines):
                rewritten = _apply_finding_to_line(new_lines[idx], finding)
                if rewritten is not None and rewritten != new_lines[idx]:
                    new_lines[idx] = rewritten
                    applied.append(f"{rel_path}:{finding.line} ({finding.symbol})")
                else:
                    plan.manual_review_items.append(
                        {
                            "file": rel_path,
                            "line": finding.line,
                            "symbol": finding.symbol,
                            "suggested_fix": finding.suggested_fix,
                        }
                    )

        updated_text = "\n".join(new_lines) + ("\n" if orig_text.endswith("\n") else "")
        if updated_text != orig_text:
            diff = "".join(
                difflib.unified_diff(
                    orig_text.splitlines(keepends=True),
                    updated_text.splitlines(keepends=True),
                    fromfile=f"a/{rel_path}",
                    tofile=f"b/{rel_path}",
                )
            )
            plan.patches.append(
                FilePatch(
                    file_path=rel_path,
                    original_content=orig_text,
                    updated_content=updated_text,
                    unified_diff=diff,
                    applied_findings=applied,
                )
            )

    # Suggest configuration / manifest changes
    if any(f.symbol == "pydantic.BaseSettings" for f in report.findings):
        plan.config_changes.append(
            {
                "file": "requirements.txt / pyproject.toml",
                "change": "Add `pydantic-settings>=2.0` alongside `pydantic>=2.0`.",
            }
        )
    for dc in report.dependency_changes:
        if dc.new_version:
            plan.config_changes.append(
                {
                    "file": dc.source_file or "requirements.txt",
                    "change": f"Pin `{dc.package}=={dc.new_version}` after verifying tests.",
                }
            )

    # Generate reproducible Python migration script
    script_lines = [
        '"""Auto-generated DependencyImpact migration script. Review before running."""',
        "from pathlib import Path",
        "",
        "PATCHES = {",
    ]
    for p in plan.patches:
        script_lines.append(f"    {p.file_path!r}: {p.updated_content!r},")
    script_lines.extend(
        [
            "}",
            "",
            "def apply(root: str = '.') -> None:",
            "    base = Path(root).resolve()",
            "    for rel, content in PATCHES.items():",
            "        target = base / rel",
            "        target.write_text(content, encoding='utf-8')",
            "        print(f'Updated {rel}')",
            "",
            "if __name__ == '__main__':",
            "    apply()",
        ]
    )
    plan.migration_script = "\n".join(script_lines) + "\n"
    return plan


def apply_migration_plan(
    plan: MigrationPlan,
    approved: bool = False,
) -> list[str]:
    """Apply generated patches ONLY when developer approval (`approved=True`) is given."""
    if not approved:
        raise PermissionError(
            "Migration patches require explicit developer approval (approved=True)."
        )
    root = Path(plan.project_root).resolve()
    updated_files: list[str] = []
    for patch in plan.patches:
        target = root / patch.file_path
        target.write_text(patch.updated_content, encoding="utf-8")
        updated_files.append(patch.file_path)
    return updated_files
