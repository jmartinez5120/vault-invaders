# SPDX-License-Identifier: MIT
# Copyright (c) 2026 John Robert Martinez
"""Entry lookup for agent requests. Agents only ever see ``public_view``s."""

PUBLIC_KEYS = ("system", "username", "env", "tag")


class EntryNotFound(Exception):
    pass


class AmbiguousEntry(Exception):
    def __init__(self, matches: "list[dict]"):
        super().__init__(f"{len(matches)} entries match")
        self.matches = matches


def public_view(e: dict) -> dict:
    return {k: e.get(k, "") for k in PUBLIC_KEYS}


def find_entry(index: "list[dict]", system: str, username: str,
               env: "str | None" = None) -> int:
    """Index of the single entry matching exactly (case-sensitive)."""
    hits = [i for i, e in enumerate(index)
            if e.get("system") == system and e.get("username") == username
            and (env is None or e.get("env") == env)]
    if not hits:
        raise EntryNotFound(f"{system}/{username}")
    if len(hits) > 1:
        raise AmbiguousEntry([public_view(index[i]) for i in hits])
    return hits[0]


def list_matching(index: "list[dict]", query: str = "") -> "list[dict]":
    q = query.lower()
    return [public_view(e) for e in index
            if not q or any(q in str(e.get(k, "")).lower() for k in PUBLIC_KEYS)]
