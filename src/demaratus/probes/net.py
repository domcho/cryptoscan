"""Bounded, rate-limited TCP helpers used by every probe.

Everything read from the network is untrusted. These helpers enforce hard
limits on time and size so that a hostile or broken endpoint cannot stall or
exhaust the scanner.
"""

from __future__ import annotations

import contextlib
import socket
import time
from collections.abc import Callable
from types import TracebackType

MAX_LINE = 8192


class ProbeError(Exception):
    """A probe could not complete; the message is safe to show to the user."""


class ConnectError(ProbeError):
    """The endpoint could not be reached at all."""


class TimedOut(ProbeError):
    """The endpoint stopped answering; unlike a close, this is not a refusal."""


class ParseError(ProbeError):
    """The endpoint sent data that does not follow the protocol."""


class Connection:
    """A TCP connection with an overall deadline and exact, bounded reads."""

    def __init__(self, sock: socket.socket, deadline: float) -> None:
        self._sock = sock
        self._deadline = deadline
        self._buffer = bytearray()

    def __enter__(self) -> Connection:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    @property
    def socket(self) -> socket.socket:
        return self._sock

    def close(self) -> None:
        with contextlib.suppress(OSError):
            self._sock.close()

    def send(self, data: bytes) -> None:
        self._arm()
        try:
            self._sock.sendall(data)
        except OSError as exc:
            raise ProbeError(f"send failed: {_describe(exc)}") from exc

    def recv_exact(self, n: int) -> bytes:
        """Read exactly ``n`` bytes or raise. ``n`` must already be bounds-checked."""
        while len(self._buffer) < n:
            self._fill()
        data = bytes(self._buffer[:n])
        del self._buffer[:n]
        return data

    def recv_line(self) -> bytes:
        """Read one LF-terminated line (without the line ending), at most MAX_LINE bytes."""
        while True:
            end = self._buffer.find(b"\n")
            if end != -1:
                line = bytes(self._buffer[:end])
                del self._buffer[: end + 1]
                return line.rstrip(b"\r")
            if len(self._buffer) > MAX_LINE:
                raise ParseError("line too long")
            self._fill()

    def _fill(self) -> None:
        self._arm()
        try:
            chunk = self._sock.recv(16384)
        except TimeoutError as exc:
            raise TimedOut("timed out waiting for data") from exc
        except OSError as exc:
            raise ProbeError(f"receive failed: {_describe(exc)}") from exc
        if not chunk:
            raise ProbeError("connection closed by peer")
        self._buffer += chunk

    def _arm(self) -> None:
        remaining = self._deadline - time.monotonic()
        if remaining <= 0:
            raise TimedOut("timed out")
        self._sock.settimeout(remaining)


class Dialer:
    """Opens connections to one endpoint, pacing them and counting them.

    The name is resolved once. The first address that accepts a connection is
    kept, so every probe of a scan talks to the same machine even if DNS
    answers change between connections.
    """

    def __init__(
        self,
        host: str,
        port: int,
        *,
        timeout: float = 5.0,
        delay: float = 0.05,
        max_connections: int = 200,
    ) -> None:
        self.host = host
        self.max_connections = max_connections
        self.port = port
        self.timeout = timeout
        self.delay = delay
        self.connections = 0
        self.address: str | None = None
        self._candidates: list[tuple[socket.AddressFamily, tuple[object, ...]]] = []
        self._pinned = False
        self._last = 0.0
        # Run on each new connection before the probe uses it (e.g. STARTTLS).
        self.prepare: Callable[[Connection], None] | None = None

    def resolve(self) -> str:
        if not self._candidates:
            try:
                infos = socket.getaddrinfo(self.host, self.port, type=socket.SOCK_STREAM)
            except OSError as exc:
                raise ConnectError(f"cannot resolve {self.host}: {_describe(exc)}") from exc
            if not infos:
                raise ConnectError(f"cannot resolve {self.host}")
            self._candidates = list(dict.fromkeys((info[0], info[4]) for info in infos))
            self.address = str(self._candidates[0][1][0])
        assert self.address is not None
        return self.address

    def connect(self, *, read_timeout: float | None = None) -> Connection:
        """Open a connection. ``read_timeout`` shortens the deadline for this one."""
        self.resolve()
        if self.connections >= self.max_connections:
            raise ConnectError(f"connection budget of {self.max_connections} reached")
        wait = self._last + self.delay - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        self.connections += 1
        try:
            sock = self._open()
        finally:
            self._last = time.monotonic()
        conn = Connection(sock, time.monotonic() + (read_timeout or self.timeout))
        if self.prepare is not None:
            try:
                self.prepare(conn)
            except BaseException:
                conn.close()
                raise
        return conn

    def _open(self) -> socket.socket:
        """Connect to the kept address, or on first use to the first one that answers."""
        error: OSError | None = None
        for family, sockaddr in self._candidates:
            sock: socket.socket | None = None
            try:
                sock = socket.socket(family, socket.SOCK_STREAM)
                sock.settimeout(self.timeout)
                sock.connect(sockaddr)
            except OSError as exc:
                if sock is not None:
                    sock.close()
                # A name may have an address that does not serve (for example
                # IPv6 first, service on IPv4 only): the first error is reported.
                error = error or exc
                continue
            if not self._pinned:
                self._candidates = [(family, sockaddr)]
                self.address = str(sockaddr[0])
                self._pinned = True
            return sock
        assert error is not None
        raise ConnectError(f"cannot connect: {_describe(error)}") from error


def _describe(exc: OSError) -> str:
    if isinstance(exc, TimeoutError):
        return "timed out"
    if isinstance(exc, ConnectionRefusedError):
        return "connection refused"
    if isinstance(exc, ConnectionResetError):
        return "connection reset"
    return exc.strerror or exc.__class__.__name__


def printable(data: bytes | str, limit: int = 255) -> str:
    """Reduce untrusted text to printable ASCII so it is safe in terminals and reports.

    Banners and algorithm names come from the endpoint; without this a
    hostile server could inject terminal escape sequences into the output.
    """
    text = data.decode("utf-8", "replace") if isinstance(data, bytes) else data
    cleaned = "".join(ch if " " <= ch <= "~" else "?" for ch in text[:limit])
    return cleaned + ("..." if len(text) > limit else "")
