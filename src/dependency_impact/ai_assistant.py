"""AI-powered migration assistant with offline reasoning and optional LLM backends."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable

from .models import ApiChangeKind, ImpactFinding


@dataclass
class MigrationGuidance:
    """Rich contextual explanation and migration example for a finding."""

    symbol: str
    file_path: str
    line: int
    why_changed: str
    context_analysis: str
    recommended_implementation: str
    migration_example: str
    confidence_score: float  # 0.0 - 1.0
    documentation_links: list[str] = field(default_factory=list)
    provider: str = "deterministic-ast-reasoner"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _read_code_context(project_root: Path, file_path: str, line: int, window: int = 4) -> str:
    target = project_root / file_path
    if not target.is_file():
        return ""
    try:
        lines = target.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError):
        return ""
    start = max(0, line - 1 - window)
    end = min(len(lines), line + window)
    return "\n".join(f"{i + 1}: {lines[i]}" for i in range(start, end))


def _explain_change_reason(finding: ImpactFinding) -> str:
    kind = finding.change_kind
    if kind == ApiChangeKind.REMOVED:
        return (
            f"`{finding.symbol}` was removed from `{finding.package}` in the target release, "
            "typically to eliminate legacy interfaces or split functionality into dedicated subpackages."
        )
    if kind == ApiChangeKind.RENAMED:
        return (
            f"`{finding.symbol}` was renamed to improve naming consistency across the `{finding.package}` API surface."
        )
    if kind == ApiChangeKind.PARAM_RENAMED:
        return (
            f"A parameter on `{finding.symbol}` was renamed in the updated signature, "
            "which causes `TypeError: got an unexpected keyword argument` at runtime."
        )
    if kind == ApiChangeKind.PARAM_REMOVED:
        return (
            f"A parameter on `{finding.symbol}` was dropped because the feature or option is no longer supported."
        )
    if kind == ApiChangeKind.PARAM_REQUIRED_ADDED:
        return (
            f"`{finding.symbol}` now requires an explicit argument that was previously optional or absent."
        )
    if kind == ApiChangeKind.DEPRECATED:
        return (
            f"`{finding.symbol}` is marked deprecated upstream and emits warnings; future major releases may remove it."
        )
    return f"`{finding.symbol}` changed signature or runtime behavior in `{finding.package}`."


def _query_optional_llm(
    prompt: str, llm_callback: Callable[[str], str] | None = None
) -> tuple[str | None, str]:
    if llm_callback is not None:
        try:
            return llm_callback(prompt), "custom-llm-callback"
        except Exception:
            return None, "deterministic-ast-reasoner"

    openai_key = os.environ.get("OPENAI_API_KEY")
    if openai_key:
        try:
            req = urllib.request.Request(
                "https://api.openai.com/v1/chat/completions",
                data=json.dumps(
                    {
                        "model": os.environ.get("DEPENDENCY_IMPACT_LLM_MODEL", "gpt-4o-mini"),
                        "messages": [{"role": "user", "content": prompt}],
                        "temperature": 0.1,
                    }
                ).encode("utf-8"),
                headers={
                    "Authorization": f"Bearer {openai_key}",
                    "Content-Type": "application/json",
                },
            )
            with urllib.request.urlopen(req, timeout=10.0) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            text = data["choices"][0]["message"]["content"]
            return text, "openai"
        except (urllib.error.URLError, OSError, KeyError, ValueError):
            pass

    return None, "deterministic-ast-reasoner"


def generate_ai_migration_assistance(
    finding: ImpactFinding,
    project_root: str | Path,
    offline: bool = True,
    llm_callback: Callable[[str], str] | None = None,
) -> MigrationGuidance:
    """Produce contextual migration explanation, example code, confidence, and doc links."""
    root = Path(project_root).resolve()
    context = _read_code_context(root, finding.file_path, finding.line)

    why = _explain_change_reason(finding)
    callers_note = (
        f" Indirectly impacts callers: {', '.join(finding.transitive_callers)}."
        if finding.transitive_callers
        else ""
    )
    context_analysis = (
        f"Used inside `{finding.affected_function}` at `{finding.file_path}:{finding.line}`.{callers_note}"
    )

    before_code = finding.code_snippet or f"# {finding.symbol} usage"
    after_code = finding.replacement_snippet or f"# {finding.suggested_fix}"
    example = f"# Before:\n{before_code}\n\n# After:\n{after_code}"

    conf = 0.92 if finding.replacement_snippet else (0.82 if finding.confidence == "high" else 0.65)
    doc_links = [finding.doc_url] if finding.doc_url else [f"https://pypi.org/project/{finding.package}/"]
    provider = "deterministic-ast-reasoner"

    if not offline or llm_callback is not None:
        prompt = (
            f"Explain and provide a concise Python migration for {finding.symbol} in {finding.package}.\n"
            f"Issue: {finding.description}\nSuggested fix: {finding.suggested_fix}\n"
            f"Code context:\n{context}"
        )
        llm_resp, used_provider = _query_optional_llm(prompt, llm_callback=llm_callback)
        if llm_resp:
            example = llm_resp
            provider = used_provider

    return MigrationGuidance(
        symbol=finding.symbol,
        file_path=finding.file_path,
        line=finding.line,
        why_changed=why,
        context_analysis=context_analysis,
        recommended_implementation=finding.suggested_fix,
        migration_example=example,
        confidence_score=conf,
        documentation_links=doc_links,
        provider=provider,
    )
