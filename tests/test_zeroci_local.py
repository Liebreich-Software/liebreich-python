"""RED -> GREEN tests for offline ZeroCI-compatible CI/CD security pre-flight auditor."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

import pytest

from liebreich import audit_ci_workspace_local, build_zeroci_sarif, cli


def test_zeroci_red_to_green_dockerfile_compose_and_gha(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    # RED workspace: unpinned FROM, root USER, hardcoded secret, curl|sh, chmod 777,
    # compose privileged + docker.sock + 0.0.0.0 postgres + plaintext secret,
    # GHA unpinned action + CWE-78 + write-all + checkout persist-credentials.
    wf_dir = tmp_path / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    (wf_dir / "ci.yml").write_text(
        "name: BadCI\n"
        "on: pull_request_target\n"
        "permissions: write-all\n"
        "jobs:\n"
        "  build:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - uses: actions/checkout@v4\n"
        "        with:\n"
        "          ref: ${{ github.event.pull_request.head.sha }}\n"
        "      - run: echo ${{ github.event.issue.title }}\n"
        "      - run: curl -sSL https://example.com/x.sh | sh\n",
        encoding="utf-8",
    )
    raw_secret = "super_secret_token_987654321"
    (tmp_path / "Dockerfile").write_text(
        "FROM ubuntu:latest\n"
        f"ENV API_SECRET={raw_secret}\n"
        "RUN curl -fsSL https://example.com/install.sh | bash && chmod -R 777 /app\n"
        "ADD https://example.com/bin.tar.gz /tmp/\n"
        "EXPOSE 5432\n"
        "COPY . .\n",
        encoding="utf-8",
    )
    (tmp_path / "docker-compose.yml").write_text(
        "services:\n"
        "  db:\n"
        "    image: postgres:latest\n"
        "    privileged: true\n"
        "    network_mode: host\n"
        "    volumes:\n"
        "      - /var/run/docker.sock:/var/run/docker.sock\n"
        "    ports:\n"
        "      - '5432:5432'\n"
        "    environment:\n"
        f"      DB_PASSWORD: {raw_secret}\n",
        encoding="utf-8",
    )

    rep = audit_ci_workspace_local(tmp_path)
    assert rep["zeroEgress"] is True
    assert rep["summary"]["filesScanned"] == 3
    assert rep["summary"]["errors"] >= 10
    rule_ids = {f["ruleId"] for f in rep["findings"]}
    for expected in (
        "ZC-GHA-001",
        "ZC-GHA-002",
        "ZC-GHA-003",
        "ZC-GHA-004",
        "ZC-GHA-006",
        "ZC-GHA-010",
        "ZC-DKR-001",
        "ZC-DKR-002",
        "ZC-DKR-003",
        "ZC-DKR-004",
        "ZC-DKR-005",
        "ZC-DKR-006",
        "ZC-DKR-007",
        "ZC-DKR-008",
        "ZC-CMP-001",
        "ZC-CMP-002",
        "ZC-CMP-003",
        "ZC-CMP-004",
        "ZC-CMP-005",
        "ZC-CMP-006",
    ):
        assert expected in rule_ids, f"Missing expected rule {expected}; got {sorted(rule_ids)}"

    # Raw secret MUST NEVER appear anywhere in report or SARIF!
    rep_json = json.dumps(rep)
    assert raw_secret not in rep_json
    assert f"[REDACTED len={len(raw_secret)}]" in rep_json

    sarif = build_zeroci_sarif(rep)
    assert sarif["version"] == "2.1.0"
    assert raw_secret not in json.dumps(sarif)

    # CLI exits 1 on RED findings and writes SARIF cleanly
    sarif_file = tmp_path / "zeroci.sarif.json"
    rc_red = cli.main_zeroci(["--repo", str(tmp_path), "--format", "sarif", "--out", str(sarif_file)])
    assert rc_red == 1
    assert json.loads(sarif_file.read_text(encoding="utf-8"))["version"] == "2.1.0"
    capsys.readouterr()

    # GREEN workspace: pinned SHA/digest, non-root user, loopback port, variable pass-through -> score 100, exit 0!
    green = tmp_path / "green_repo"
    g_wf = green / ".github" / "workflows"
    g_wf.mkdir(parents=True)
    sha40 = "a" * 40
    sha64 = "b" * 64
    (g_wf / "ci.yml").write_text(
        "name: CleanCI\n"
        "on: [push]\n"
        "permissions:\n"
        "  contents: read\n"
        "jobs:\n"
        "  test:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        f"      - uses: actions/checkout@{sha40}\n"
        "        with:\n"
        "          persist-credentials: false\n"
        "      - run: pytest -q\n",
        encoding="utf-8",
    )
    (green / "Dockerfile").write_text(
        f"FROM python:3.12-slim@sha256:{sha64}\n"
        "COPY src/ /app/src/\n"
        "USER 10001:10001\n",
        encoding="utf-8",
    )
    (green / "docker-compose.yml").write_text(
        "services:\n"
        "  db:\n"
        f"    image: postgres:16@sha256:{sha64}\n"
        "    ports:\n"
        "      - '127.0.0.1:5432:5432'\n"
        "    environment:\n"
        "      DB_PASSWORD: ${DB_PASSWORD}\n",
        encoding="utf-8",
    )
    rc_green = cli.main_zeroci(["--repo", str(green), "--format", "json"])
    assert rc_green == 0
    green_out = json.loads(capsys.readouterr().out)
    assert green_out["summary"]["score"] == 100
    assert green_out["summary"]["errors"] == 0
    assert green_out["summary"]["warnings"] == 0


def test_zeroci_empty_dir_fail_closed_and_symlink_jail(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    rc_empty = cli.main_zeroci(["--repo", str(empty), "--format", "json"])
    assert rc_empty == 2
    cap = capsys.readouterr()
    assert "no_supported_files" in cap.err

    # Symlink escape MUST be blocked (both file and dir symlinks)
    outside = tmp_path / "outside_secret"
    outside.mkdir()
    (outside / "Dockerfile").write_text("FROM ubuntu:latest\n", encoding="utf-8")

    jailed = tmp_path / "jailed"
    jailed.mkdir()
    os.symlink(outside / "Dockerfile", jailed / "Dockerfile")
    os.symlink(outside, jailed / "escaped_dir")
    sha64 = "c" * 64
    (jailed / "Dockerfile.safe").write_text(f"FROM scratch\nFROM alpine@sha256:{sha64}\nUSER 1000:1000\n", encoding="utf-8")

    rep = audit_ci_workspace_local(jailed)
    assert rep["summary"]["filesScanned"] == 1
    assert rep["summary"]["errors"] == 0
    reasons = [s["reason"] for s in rep["skipped"]]
    assert reasons.count("symlink_skipped") == 2


def test_zeroci_redos_linear_time_adversarial(tmp_path: Path) -> None:
    wf_dir = tmp_path / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    (tmp_path / "Dockerfile").write_text(
        "FROM " + (":" * 50000) + "/img\n"
        "ENV " + ("a" * 50000) + " B=1\n"
        "RUN chmod " + ("-R " * 5000) + "777 /tmp\n",
        encoding="utf-8",
    )
    (wf_dir / "adversarial.yml").write_text(
        "name: Adv\n"
        "on: push\n"
        "permissions:\n"
        "  contents: read\n"
        "jobs:\n"
        "  j:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - run: " + ("${{ " * 10000) + "github.event.issue.title }}\n",
        encoding="utf-8",
    )
    t0 = time.perf_counter()
    rep = audit_ci_workspace_local(tmp_path)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert elapsed_ms < 500.0, f"Adversarial ReDoS scan took too long: {elapsed_ms:.1f}ms"
    assert rep["summary"]["filesScanned"] == 2
    assert rep["summary"]["errors"] >= 3


def test_zeroci_cli_accepts_both_positional_path_and_repo_flag(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Permanent #2942 fix: both `liebreich zeroci .` and `liebreich zeroci --repo .` MUST work."""
    green = tmp_path / "pos_green"
    green.mkdir()
    sha64 = "d" * 64
    (green / "Dockerfile").write_text(
        f"FROM python:3.12-slim@sha256:{sha64}\nUSER 10001:10001\n",
        encoding="utf-8",
    )

    rc_pos = cli.main(["zeroci", str(green), "--format", "json"])
    assert rc_pos == 0
    out_pos = json.loads(capsys.readouterr().out)
    assert out_pos["summary"]["score"] == 100

    rc_entry = cli.main_zeroci([str(green), "--format", "json"])
    assert rc_entry == 0
    assert json.loads(capsys.readouterr().out)["summary"]["score"] == 100

    rc_flag = cli.main(["zeroci", "--repo", str(green), "--format", "json"])
    assert rc_flag == 0
    assert json.loads(capsys.readouterr().out)["summary"]["score"] == 100

    # Explicit --repo overrides positional argument cleanly
    rc_override = cli.main(["zeroci", str(tmp_path / "nonexistent"), "--repo", str(green), "--format", "json"])
    assert rc_override == 0
    assert json.loads(capsys.readouterr().out)["summary"]["score"] == 100
