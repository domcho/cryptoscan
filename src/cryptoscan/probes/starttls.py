"""STARTTLS: upgrade a plain-text mail connection so the TLS probe can run on it.

Only the commands needed to request the upgrade are sent. No login, no mail.
"""

from __future__ import annotations

from collections.abc import Callable

from cryptoscan.probes.net import ConnectError, Connection, ProbeError

MAX_LINES = 64
CLIENT_NAME = b"cryptoscan.invalid"


def _refused(protocol: str) -> ConnectError:
    # ConnectError, so the TLS probe reports it instead of reading it as a refusal.
    return ConnectError(f"{protocol} server did not accept STARTTLS")


def _read_reply(conn: Connection, done: Callable[[bytes], bool]) -> bytes:
    """Read lines until ``done(line)``; return that last line."""
    for _ in range(MAX_LINES):
        line = conn.recv_line()
        if done(line):
            return line
    raise ProbeError("reply too long")


def _smtp_final(line: bytes) -> bool:
    return len(line) >= 3 and line[:3].isdigit() and line[3:4] != b"-"


def smtp(conn: Connection) -> None:
    try:
        if not _read_reply(conn, _smtp_final).startswith(b"220"):
            raise _refused("SMTP")
        conn.send(b"EHLO " + CLIENT_NAME + b"\r\n")
        if not _read_reply(conn, _smtp_final).startswith(b"250"):
            raise _refused("SMTP")
        conn.send(b"STARTTLS\r\n")
        if not _read_reply(conn, _smtp_final).startswith(b"220"):
            raise _refused("SMTP")
    except ConnectError:
        raise
    except ProbeError as exc:
        raise ConnectError(f"SMTP STARTTLS failed: {exc}") from exc


def imap(conn: Connection) -> None:
    try:
        if not conn.recv_line().startswith(b"* OK"):
            raise _refused("IMAP")
        conn.send(b"a1 STARTTLS\r\n")
        if not _read_reply(conn, lambda line: line.startswith(b"a1 ")).startswith(b"a1 OK"):
            raise _refused("IMAP")
    except ConnectError:
        raise
    except ProbeError as exc:
        raise ConnectError(f"IMAP STARTTLS failed: {exc}") from exc


def pop3(conn: Connection) -> None:
    try:
        if not conn.recv_line().startswith(b"+OK"):
            raise _refused("POP3")
        conn.send(b"STLS\r\n")
        if not conn.recv_line().startswith(b"+OK"):
            raise _refused("POP3")
    except ConnectError:
        raise
    except ProbeError as exc:
        raise ConnectError(f"POP3 STARTTLS failed: {exc}") from exc


STARTTLS: dict[str, Callable[[Connection], None]] = {"smtp": smtp, "imap": imap, "pop3": pop3}
