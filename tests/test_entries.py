import pytest

from vi_agent.entries import (AmbiguousEntry, EntryNotFound, find_entry,
                              list_matching, public_view)

IDX = [{"system": "pg", "username": "admin", "env": "DEV", "tag": ""},
       {"system": "pg", "username": "admin", "env": "PROD", "tag": "WORK"}]


def test_find_entry_ambiguous_then_env_resolves():
    with pytest.raises(AmbiguousEntry) as ei: find_entry(IDX, "pg", "admin")
    assert len(ei.value.matches) == 2
    assert find_entry(IDX, "pg", "admin", "PROD") == 1
    with pytest.raises(EntryNotFound): find_entry(IDX, "pg", "root")


def test_find_entry_is_case_sensitive():
    with pytest.raises(EntryNotFound): find_entry(IDX, "PG", "admin", "DEV")
    with pytest.raises(EntryNotFound): find_entry(IDX, "pg", "admin", "dev")


def test_list_matching():
    assert [e["env"] for e in list_matching(IDX, "work")] == ["PROD"]
    assert set(list_matching(IDX)[0]) == {"system", "username", "env", "tag"}


def test_public_view_drops_secrets():
    e = {"system": "s", "username": "u", "env": "E", "tag": "T",
         "password": "p", "notes": "n", "agent_access": {"x": 1}}
    assert public_view(e) == {"system": "s", "username": "u", "env": "E", "tag": "T"}
    assert "password" not in list_matching([e], "s")[0]
