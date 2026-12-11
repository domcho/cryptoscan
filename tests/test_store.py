from __future__ import annotations

import json
import os
import stat
import sys
from collections.abc import Callable
from pathlib import Path

import pytest

from cryptoscan.catalog import load_catalog
from cryptoscan.classify import observe
from cryptoscan.cli import EXIT_ERROR, EXIT_OK, main
from cryptoscan.models import EndpointResult, Role, Severity, Verdict
from cryptoscan.store import Status, Store, StoreError, clean_text

from .conftest import TcpServer

TARGET = "ssh://host.example:22"


def result(*kex: str, complete: bool = True, reachable: bool = True) -> EndpointResult:
    catalog = load_catalog()
    r = EndpointResult(TARGET, "host.example", 22, "ssh", reachable=reachable, complete=complete)
    r.verdict = Verdict.CLASSICAL_ONLY
    r.observations = [
        observe(Role.KEY_EXCHANGE, name, "SSH key exchange", catalog.ssh(Role.KEY_EXCHANGE, name))
        for name in kex
    ]
    if not reachable:
        r.error = "cannot connect: timed out"
    return r


@pytest.fixture
def store(tmp_path: Path) -> Store:
    return Store(tmp_path / "t.db")


def test_first_scan_creates_findings_only_for_issues(store: Store) -> None:
    changes = store.record_scan(result("curve25519-sha256", "mlkem768x25519-sha256"))
    assert (changes.new, changes.reopened, changes.resolved) == (1, 0, 0)
    (finding,) = store.findings()
    assert finding["name"] == "SSH accepts weak cryptography"
    assert finding["context"] == "1 weak option"
    assert finding["status"] == "open" and finding["severity"] == "high"
    assert finding["target"] == TARGET
    assert finding["issues"] == ["quantum-vulnerable", "classically-weak"]
    assert [i["name"] for i in finding["details"]["items"]] == ["curve25519-sha256"]


def test_an_endpoint_is_one_finding_however_many_weak_options(store: Store) -> None:
    catalog = load_catalog()
    r = result("curve25519-sha256", "ecdh-sha2-nistp256", "diffie-hellman-group1-sha1")
    for role, context, name in (
        (Role.AUTHENTICATION, "SSH host key", "ssh-ed25519"),
        (Role.INTEGRITY, "SSH MAC", "hmac-md5"),
        (Role.ENCRYPTION, "SSH cipher", "aes256-gcm@openssh.com"),
    ):
        r.observations.append(observe(role, name, context, catalog.ssh(role, name)))
    changes = store.record_scan(r)
    assert changes.new == 1
    (finding,) = store.findings()
    items = finding["details"]["items"]
    assert finding["context"] == "5 weak options" and len(items) == 5
    assert finding["severity"] == "high" and items[0]["severity"] == "high"
    assert items[-1]["name"] == "hmac-md5"  # low (deprecated, not broken): listed last
    assert finding["classical"] == "broken" and finding["pq"] == "vulnerable"
    assert set(finding["issues"]) == {
        "quantum-vulnerable", "classically-broken", "classically-weak"
    }  # fmt: skip
    assert store.assets()[0]["active"] == 1
    assert len(store.findings(role="integrity")) == 1 and store.findings(role="protocol") == []


def test_acceptable_options_alone_are_not_a_finding(store: Store) -> None:
    catalog = load_catalog()
    r = result("mlkem768x25519-sha256")
    aes = observe(
        Role.ENCRYPTION, "aes128-ctr", "SSH cipher", catalog.ssh(Role.ENCRYPTION, "aes128-ctr")
    )
    assert aes.severity is Severity.INFO
    r.observations.append(aes)
    assert store.record_scan(r).new == 0 and store.findings(statuses=None) == []
    r.observations += result("curve25519-sha256").observations
    store.record_scan(r)
    (finding,) = store.findings()
    assert [i["name"] for i in finding["details"]["items"]] == ["curve25519-sha256"]


def test_partial_fix_is_logged_and_the_finding_stays_open(store: Store) -> None:
    store.record_scan(result("curve25519-sha256", "ecdh-sha2-nistp256"))
    changes = store.record_scan(result("curve25519-sha256", "ecdh-sha2-nistp384"))
    assert (changes.unchanged, changes.resolved) == (1, 0)
    finding = store.finding(store.findings()[0]["id"])
    assert finding["status"] == "open" and finding["context"] == "2 weak options"
    event = finding["events"][-1]
    assert (event["kind"], event["old_value"], event["new_value"]) == ("changed", "2", "2")
    assert event["comment"] == (
        "No longer accepted: ecdh-sha2-nistp256. Newly accepted: ecdh-sha2-nistp384."
    )
    # A scan that was cut short proves nothing about what is gone.
    store.record_scan(result("curve25519-sha256", complete=False))
    assert [e["kind"] for e in store.finding(finding["id"])["events"]] == ["detected", "changed"]


def test_rescan_updates_instead_of_duplicating_and_keeps_workflow_state(store: Store) -> None:
    store.record_scan(result("curve25519-sha256"))
    (finding,) = store.findings()
    store.update_finding(
        finding["id"], status=Status.IN_PROGRESS, owner="Ana", due_date="2027-03-31"
    )

    changes = store.record_scan(result("curve25519-sha256"))
    assert (changes.new, changes.unchanged) == (0, 1)
    (again,) = store.findings()
    assert again["id"] == finding["id"]
    assert (again["status"], again["owner"], again["due_date"]) == (
        "in_progress",
        "Ana",
        "2027-03-31",
    )


def test_fixed_finding_resolves_and_regression_reopens(store: Store) -> None:
    store.record_scan(result("curve25519-sha256", "ecdh-sha2-nistp256"))
    changes = store.record_scan(result("mlkem768x25519-sha256"))
    assert changes.resolved == 1
    resolved = store.findings(statuses=[Status.RESOLVED])
    assert len(resolved) == 1 and resolved[0]["resolved_at"]

    changes = store.record_scan(result("curve25519-sha256"))
    assert changes.reopened == 1
    reopened = store.finding(resolved[0]["id"])
    assert reopened["status"] == "open" and reopened["resolved_at"] is None
    assert [e["kind"] for e in reopened["events"]] == ["detected", "resolved", "reopened"]


def test_failed_or_partial_scan_never_resolves_anything(store: Store) -> None:
    store.record_scan(result("curve25519-sha256", "ecdh-sha2-nistp256"))
    assert store.record_scan(result(reachable=False)).resolved == 0
    assert store.record_scan(result("curve25519-sha256", complete=False)).resolved == 0
    (finding,) = store.findings()
    assert finding["status"] == "open"
    (asset,) = store.assets()
    assert asset["scans"] == 3 and asset["active"] == 1 and asset["high"] == 1


def test_accepted_risk_is_hidden_from_active_but_resolves_when_gone(store: Store) -> None:
    store.record_scan(result("curve25519-sha256"))
    (finding,) = store.findings()
    store.update_finding(finding["id"], status=Status.ACCEPTED_RISK, comment="Legacy device")
    assert store.findings(statuses=[Status.OPEN, Status.IN_PROGRESS]) == []
    assert store.assets()[0]["active"] == 0

    store.record_scan(result("curve25519-sha256"))  # still there: status is kept
    assert store.finding(finding["id"])["status"] == "accepted_risk"
    store.record_scan(result("mlkem768x25519-sha256"))
    assert store.finding(finding["id"])["status"] == "resolved"


def test_update_rules_and_history(store: Store) -> None:
    store.record_scan(result("curve25519-sha256"))
    fid = store.findings()[0]["id"]
    with pytest.raises(StoreError, match="cannot be set by hand"):
        store.update_finding(fid, status=Status.RESOLVED)
    with pytest.raises(StoreError, match="YYYY-MM-DD"):
        store.update_finding(fid, due_date="next week")
    with pytest.raises(StoreError, match="nothing to change"):
        store.update_finding(fid, status=Status.OPEN)
    with pytest.raises(StoreError, match="no finding"):
        store.update_finding(999, owner="x")

    store.update_finding(fid, comment="Raised with vendor\x1b[2J")
    store.update_finding(fid, due_date="2027-01-15")
    store.update_finding(fid, due_date="")
    finding = store.finding(fid)
    assert finding["due_date"] is None
    kinds = [e["kind"] for e in finding["events"]]
    assert kinds == ["detected", "comment", "due_date", "due_date"]
    assert "\x1b" not in finding["events"][1]["comment"]


def test_filters_and_summary(store: Store) -> None:
    catalog = load_catalog()
    r = result("curve25519-sha256")
    r.observations.append(
        observe(
            Role.AUTHENTICATION,
            "ssh-ed25519",
            "SSH host key",
            catalog.ssh(Role.AUTHENTICATION, "ssh-ed25519"),
        )
    )
    store.record_scan(r)
    assert [f["severity"] for f in store.findings()] == ["high"]
    assert len(store.findings(min_severity=Severity.HIGH)) == 1
    assert len(store.findings(role="authentication")) == 1
    assert len(store.findings(asset="host.example")) == 1
    assert store.findings(asset="other") == []
    # Filter text is data, never SQL.
    assert store.findings(asset="' OR 1=1 --") == []

    summary = store.summary()
    assert summary["assets"] == 1
    assert summary["verdicts"] == {"classical_only": 1}
    assert summary["active_by_severity"] == {"high": 1}


def test_latest_result_and_delete(store: Store) -> None:
    changes = store.record_scan(result("curve25519-sha256"))
    stored = store.latest_result(changes.asset_id)
    assert stored is not None and stored["target"] == TARGET
    store.delete_asset(changes.asset_id)
    assert store.assets() == [] and store.findings(statuses=None) == []
    with pytest.raises(StoreError):
        store.delete_asset(changes.asset_id)


def test_database_file_is_private_and_reopens(tmp_path: Path) -> None:
    path = tmp_path / "sub" / "t.db"
    with Store(path) as first:
        first.record_scan(result("curve25519-sha256"))
    if sys.platform != "win32":
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    with Store(path) as second:
        assert len(second.findings()) == 1


def test_version_1_database_is_upgraded(tmp_path: Path) -> None:
    """Version 1 had one finding per weak option; they become one per endpoint."""
    import sqlite3

    from cryptoscan import store as store_module

    path = tmp_path / "old.db"
    with Store(path) as new:
        scan = new.record_scan(result("curve25519-sha256")).scan_id
    db = sqlite3.connect(path)
    db.execute("DELETE FROM finding_events")
    db.execute("DELETE FROM findings")
    old = [
        ("SSH key exchange|curve25519-sha256", "key_exchange", "curve25519-sha256",
         "SSH key exchange", "vulnerable", "ok", "high", '["quantum-vulnerable"]',
         "in_progress", "Ana", "2027-03-31", None),
        ("SSH MAC|hmac-md5", "integrity", "hmac-md5", "SSH MAC", "safe", "broken", "high",
         '["classically-broken"]', "open", "", None, None),
        ("SSH MAC|hmac-sha1", "integrity", "hmac-sha1", "SSH MAC", "safe", "weak", "low",
         '["classically-weak"]', "resolved", "", None, "2026-12-02T00:00:00+00:00"),
    ]  # fmt: skip
    for row in old:
        db.execute(
            "INSERT INTO findings (asset_id, key, role, name, context, pq, classical, severity, "
            "issues, family, note, details, status, owner, due_date, first_seen, last_seen, "
            "last_scan_id, resolved_at) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, '', '', '{}', ?, ?, ?, "
            "'2026-12-01T00:00:00+00:00', '2026-12-03T00:00:00+00:00', ?, ?)",
            (*row[:11], scan, row[11]),
        )
    db.execute("PRAGMA user_version = 1")
    db.commit()
    db.close()

    with Store(path) as upgraded:
        (finding,) = upgraded.findings(statuses=None)
        assert finding["key"] == store_module.ENDPOINT_KEY
        assert finding["name"] == "SSH accepts weak cryptography"
        assert [i["name"] for i in finding["details"]["items"]] == [
            "hmac-md5", "curve25519-sha256"
        ]  # fmt: skip
        assert (finding["status"], finding["owner"], finding["due_date"]) == (
            "in_progress", "Ana", "2027-03-31"
        )  # fmt: skip
        assert finding["first_seen"].startswith("2026-12-01") and finding["resolved_at"] is None
        assert "Combined from 3 findings" in upgraded.finding(finding["id"])["events"][0]["comment"]
        # The next scan continues the same finding.
        changes = upgraded.record_scan(result("curve25519-sha256"))
        assert (changes.new, changes.unchanged) == (0, 1)
    with Store(path) as again:  # upgraded once only
        assert len(again.findings(statuses=None)) == 1


def test_foreign_file_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "not-a-db"
    path.write_bytes(b"this is not sqlite" * 100)
    with pytest.raises(StoreError):
        Store(path)


def test_clean_text() -> None:
    assert clean_text("  ok\tthen\x00\x1b[31m  ") == "ok then  [31m"
    with pytest.raises(StoreError):
        clean_text("x" * 3000)


def test_cli_workflow(
    ssh_server: Callable[..., TcpServer], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    db = str(tmp_path / "cli.db")
    server = ssh_server(kex=["curve25519-sha256"], host_keys=["ssh-mldsa44-ed25519"])
    target = f"ssh://127.0.0.1:{server.port}"

    assert main(["scan", target, "--save", "--db", db]) == EXIT_OK
    assert "1 new, 0 reopened, 0 resolved" in capsys.readouterr().err

    assert main(["findings", "--db", db, "--format", "json"]) == EXIT_OK
    (finding,) = json.loads(capsys.readouterr().out)
    fid = str(finding["id"])

    args = ["update", fid, "--db", db, "--status", "in_progress", "--owner", "Ana"]
    assert main([*args, "--due", "2027-06-30", "--comment", "Upgrade planned"]) == EXIT_OK
    out = capsys.readouterr().out
    assert "in_progress" in out and "Ana" in out and "Upgrade planned" in out

    assert main(["update", fid, "--db", db]) == EXIT_ERROR
    assert "nothing to change" in capsys.readouterr().err

    assert main(["assets", "--db", db]) == EXIT_OK
    assert "classical_only" in capsys.readouterr().out
    assert main(["show", fid, "--db", db]) == EXIT_OK
    assert "History:" in capsys.readouterr().out
    assert main(["findings", "--db", db, "--min-severity", "high"]) == EXIT_OK
    assert "1 finding" in capsys.readouterr().out
