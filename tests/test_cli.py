from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

import pytest

from demaratus import __version__
from demaratus.cli import EXIT_ERROR, EXIT_FINDINGS, EXIT_OK, main

from .conftest import TcpServer


def test_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exit_info:
        main(["--version"])
    assert exit_info.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_text_report(
    ssh_server: Callable[..., TcpServer], capsys: pytest.CaptureFixture[str]
) -> None:
    server = ssh_server(kex=["mlkem768x25519-sha256", "curve25519-sha256"])
    assert main(["scan", f"ssh://127.0.0.1:{server.port}", "--delay", "0"]) == EXIT_OK
    out = capsys.readouterr().out
    assert "PQ OPTIONAL" in out
    assert "mlkem768x25519-sha256" in out and "VULNERABLE" in out
    assert "\x1b" not in out  # no colour when output is not a terminal


def test_json_report_and_protocol_detection(
    ssh_server: Callable[..., TcpServer], tmp_path: Path
) -> None:
    server = ssh_server(kex=["curve25519-sha256"])
    report = tmp_path / "report.json"
    # No scheme and an unknown port: the protocol is detected from the banner.
    code = main(["scan", f"127.0.0.1:{server.port}", "--format", "json", "-o", str(report)])
    assert code == EXIT_OK
    document = json.loads(report.read_text(encoding="utf-8"))
    assert document["schema_version"] == 1
    assert document["tool"] == {"name": "demaratus", "version": __version__}
    (result,) = document["results"]
    assert result["protocol"] == "ssh"
    assert result["verdict"] == "classical_only"
    assert result["max_severity"] == "high"
    kex = next(o for o in result["observations"] if o["role"] == "key_exchange")
    assert kex["key"] == "SSH key exchange|curve25519-sha256"
    assert kex["pq"] == "vulnerable" and kex["issues"] == ["quantum-vulnerable", "classically-weak"]


def test_fail_on(ssh_server: Callable[..., TcpServer], capsys: pytest.CaptureFixture[str]) -> None:
    classical = ssh_server(kex=["curve25519-sha256"])
    target = f"ssh://127.0.0.1:{classical.port}"
    assert main(["scan", target, "--fail-on", "high"]) == EXIT_FINDINGS
    assert main(["scan", target]) == EXIT_OK

    # PQ-only key exchange with classical host keys: medium, not high.
    enforced = ssh_server(kex=["mlkem768x25519-sha256"])
    target = f"ssh://127.0.0.1:{enforced.port}"
    assert main(["scan", target, "--fail-on", "high"]) == EXIT_OK
    assert main(["scan", target, "--fail-on", "medium"]) == EXIT_FINDINGS
    capsys.readouterr()


def test_targets_file_and_limit(
    ssh_server: Callable[..., TcpServer], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    server = ssh_server(kex=["curve25519-sha256"])
    listing = tmp_path / "targets.txt"
    listing.write_text(
        f"# lab\nssh://127.0.0.1:{server.port}   # first\n\nssh://127.0.0.1:{server.port}\n",
        encoding="utf-8",
    )
    assert main(["scan", "-f", str(listing)]) == EXIT_OK
    assert server.connections == 1  # duplicates are scanned once
    capsys.readouterr()

    assert main(["scan", "ssh://a.example", "ssh://b.example", "--max-targets", "1"]) == EXIT_ERROR
    assert "exceed the limit" in capsys.readouterr().err


@pytest.mark.parametrize("argv", [["scan"], ["scan", "ftp://example.com"], ["scan", "bad host"]])
def test_bad_input_is_an_error(argv: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    assert main(argv) == EXIT_ERROR
    assert "demaratus: error:" in capsys.readouterr().err


def test_unreachable_target_is_an_error(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["scan", "ssh://127.0.0.1:1", "--timeout", "1"]) == EXIT_ERROR
    assert "Not scanned" in capsys.readouterr().out
