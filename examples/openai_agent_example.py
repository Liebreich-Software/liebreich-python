"""Minimal OpenAI Function Calling + Liebreich SDK example (zero extra boilerplate)."""

from __future__ import annotations

import json
from liebreich import LiebreichClient, agent_tools


def run_demo() -> None:
    client = LiebreichClient()
    tools = agent_tools.openai_tools(
        include=["enrich_b2b_company", "audit_website_360", "verify_attestation"]
    )
    print(f"Exported {len(tools)} OpenAI tool definitions:")
    for t in tools:
        print(f"  - {t['function']['name']}")

    # Simulated model tool_call execution
    report = agent_tools.dispatch_tool_call(
        client,
        "audit_website_360",
        json.dumps({"url": "https://liebreichsoftware.com"}),
    )
    print("360° Score:", report.get("overallScore"), report.get("overallGrade"))
    if "proof" in report:
        verification = client.verify_attestation(report)
        print("Ed25519 Proof Valid:", verification.get("valid"), "kid:", verification.get("kid"))


if __name__ == "__main__":
    run_demo()
