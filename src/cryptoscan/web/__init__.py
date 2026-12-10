"""Local web interface. See ``server.py`` for its security model."""

from cryptoscan.web.server import launch, make_server, serve

__all__ = ["launch", "make_server", "serve"]
