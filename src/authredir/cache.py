"""Bounded LRU store for assembled hit lists.

Keys are the full question triple ``(site, min_risk, take)``; the floor is
part of the key so two questions that share a site and a width but differ in
the risk floor can never collide.

The capacity is a hard cap: a store built with capacity ``0`` keeps nothing
and every fetch misses; capacity ``c`` never holds more than ``c`` resident
lists.  A stored list is the store's own property.  :meth:`fetch` returns the
resident list for read-only assembly by the query stage; callers that receive
answers always get fresh dicts/lists (see :mod:`authredir.query`), so editing
a returned payload can never poison the store or a later answer.
"""

from __future__ import annotations

from collections import OrderedDict


class Cache:
    """A small key/value store with a resident cap."""

    __slots__ = ("capacity", "_data", "hits", "misses")

    def __init__(self, capacity=8):
        self.capacity = max(0, int(capacity))
        self._data = OrderedDict()
        self.hits = 0
        self.misses = 0

    def fetch(self, key):
        """Return the resident list for ``key`` or ``None`` on a miss.

        A stored empty list is a real hit (it is not ``None``).  A fetch
        refreshes the key's LRU position.
        """
        if key in self._data:
            self.hits += 1
            self._data.move_to_end(key)
            return self._data[key]
        self.misses += 1
        return None

    def store(self, key, hits):
        """Insert or refresh ``key``, evicting the least recently used.

        At capacity zero the write is dropped so the resident count can never
        exceed the tier.  The list is retained as given; the query stage only
        ever hands out copies of its dicts.
        """
        if self.capacity <= 0:
            return
        if key in self._data:
            self._data.move_to_end(key)
            self._data[key] = hits
            return
        while len(self._data) >= self.capacity:
            self._data.popitem(last=False)
        self._data[key] = hits

    def stats(self):
        return {"hits": self.hits, "misses": self.misses,
                "size": len(self._data)}

    def keys(self):
        return list(self._data)
