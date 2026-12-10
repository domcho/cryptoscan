"""Protocol detection for targets given without a scheme on an unknown port."""

from __future__ import annotations

from cryptoscan.probes.net import ConnectError, Dialer, ProbeError

BANNER_WAIT = 2.0  # seconds to wait for a server-first protocol to announce itself

_GREETINGS = ((b"SSH-", "ssh"), (b"220", "smtp"), (b"* OK", "imap"), (b"+OK", "pop3"))


def detect_protocol(dialer: Dialer) -> str:
    """Name the protocol from the server's greeting; no greeting means TLS.

    SSH and mail servers speak first; TLS servers wait for the client. So the
    test is to connect, say nothing, and see what arrives.
    """
    conn = dialer.connect(read_timeout=BANNER_WAIT)
    with conn:
        try:
            line = conn.recv_line()
        except ConnectError:
            raise
        except ProbeError:
            return "tls"
    for prefix, protocol in _GREETINGS:
        if line.startswith(prefix):
            return protocol
    return "tls"
