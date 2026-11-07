"""Adapter registry.

To support a new open-source firmware, add an adapter module with:

* ``probe(http)`` (or ``probe(host, port)`` for TCP protocols) -> evidence or None
* a ``BaseAdapter`` subclass implementing describe/capabilities/read/apply/restore

then register it in ``ADAPTERS`` below. Detection tries adapters in order.
"""

from __future__ import annotations

from typing import List

from . import axeos, braiinsos, cgminer

# HTTP adapters are probed in this order on every open HTTP port.
HTTP_ADAPTERS = [axeos, braiinsos]

# Raw-TCP adapters.
TCP_ADAPTERS = [cgminer]

__all__: List[str] = ["axeos", "braiinsos", "cgminer", "HTTP_ADAPTERS", "TCP_ADAPTERS"]
