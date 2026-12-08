"""Dependency update notifications via Email, Slack, Microsoft Teams, and Webhooks."""

from __future__ import annotations

import json
import smtplib
import urllib.error
import urllib.request
from email.message import EmailMessage
from typing import Any

from .models import CompatibilityReport


def build_notification_payload(
    report: CompatibilityReport, channel: str = "webhook"
) -> dict[str, Any]:
    """Build formatted notification payloads for Slack, MS Teams, or generic webhooks."""
    summary_text = (
        f"DependencyImpact Scan ({report.compatibility_status.upper()} | Risk {report.risk_score}/100)\n"
        f"Project: {report.project_root}\n"
        f"Updated deps: {len(report.dependency_changes)} | "
        f"Breaking: {report.breaking_count} | Warnings: {report.warning_count} | "
        f"CVEs: {len(report.vulnerabilities)}"
    )

    ch = channel.lower()
    if ch == "slack":
        return {
            "text": summary_text,
            "blocks": [
                {"type": "header", "text": {"type": "plain_text", "text": f"DependencyImpact: {report.compatibility_status.upper()}"}},
                {"type": "section", "text": {"type": "mrkdwn", "text": summary_text}},
            ],
        }
    if ch in ("teams", "msteams"):
        color = "dc2626" if report.breaking_count > 0 else ("d97706" if report.warning_count > 0 else "16a34a")
        return {
            "@type": "MessageCard",
            "@context": "http://schema.org/extensions",
            "themeColor": color,
            "summary": "DependencyImpact Compatibility Report",
            "title": f"DependencyImpact: {report.compatibility_status.upper()} (Risk {report.risk_score}/100)",
            "text": summary_text.replace("\n", "<br>"),
        }
    return report.to_dict()


def send_webhook_notification(
    report: CompatibilityReport,
    webhook_url: str,
    channel: str = "webhook",
    timeout: float = 6.0,
) -> bool:
    """Send notification payload to Slack, Microsoft Teams, or generic webhook URL."""
    payload = build_notification_payload(report, channel=channel)
    req = urllib.request.Request(
        webhook_url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "User-Agent": "DependencyImpact/1.0"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return 200 <= resp.status < 300
    except (urllib.error.URLError, OSError):
        return False


def send_email_notification(
    report: CompatibilityReport,
    smtp_host: str,
    smtp_port: int,
    sender: str,
    recipients: list[str],
    username: str | None = None,
    password: str | None = None,
    use_tls: bool = True,
) -> bool:
    """Send compatibility report summary via SMTP email."""
    msg = EmailMessage()
    msg["Subject"] = f"[DependencyImpact] {report.compatibility_status.upper()} (Risk {report.risk_score}/100)"
    msg["From"] = sender
    msg["To"] = ", ".join(recipients)
    msg.set_content(
        f"Project: {report.project_root}\n"
        f"Status: {report.compatibility_status}\n"
        f"Risk Score: {report.risk_score}/100\n"
        f"Breaking Findings: {report.breaking_count}\n"
        f"Warnings: {report.warning_count}\n"
        f"Vulnerabilities: {len(report.vulnerabilities)}\n"
    )
    try:
        with smtplib.SMTP(smtp_host, smtp_port, timeout=10) as server:
            if use_tls:
                server.starttls()
            if username and password:
                server.login(username, password)
            server.send_message(msg)
        return True
    except OSError:
        return False
