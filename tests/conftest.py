"""Every test stays offline. DNS and HTTP are fixtures, never sockets."""

from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def block_network(monkeypatch):
    import socket

    def blocked(*args, **kwargs):
        raise AssertionError(f"Castalia tests must not use the network: {args!r} {kwargs!r}")

    monkeypatch.setattr(socket, "create_connection", blocked)
    monkeypatch.setattr(socket, "getaddrinfo", blocked)

    class Guard:
        def __init__(self, *args, **kwargs):
            raise AssertionError("Castalia tests must not open a socket")

    monkeypatch.setattr(socket, "socket", Guard)
