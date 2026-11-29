"""Parsing which hosts a query constrained host.name to."""

import pytest

from ogar.hunt.searched import combine_host_search, host_constraint, searched_sentence


def test_a_projection_is_not_a_host_filter() -> None:
    assert host_constraint("FROM logs-* | STATS n = COUNT(*)") is None
    assert host_constraint("FROM logs-* | KEEP host.name, process.name") is None
    assert host_constraint("FROM logs-* | STATS n = COUNT(*) BY host.name") is None


def test_equality_and_in_list_are_the_hosts_searched() -> None:
    assert host_constraint('FROM logs-* | WHERE host.name == "WS-01.corp.local"') == frozenset(
        {"ws-01"}
    )
    assert host_constraint(
        'FROM logs-* | WHERE host.name == "ws-01" OR host.name == "ws-02"'
    ) == frozenset({"ws-01", "ws-02"})
    assert host_constraint('WHERE TO_LOWER(host.name) IN ("ws-01", "ws-02")') == frozenset(
        {"ws-01", "ws-02"}
    )
    assert host_constraint('host.name: "ws-01"') == frozenset({"ws-01"})


def test_a_filter_that_is_not_a_host_list_is_unparsed() -> None:
    for query in (
        'WHERE host.name LIKE "ws*"',
        'WHERE host.name != "ws-01"',
        'WHERE NOT host.name == "ws-01"',
    ):
        with pytest.raises(ValueError):
            host_constraint(query)


def test_one_unconstrained_query_covers_the_scope() -> None:
    found = combine_host_search(
        [
            'FROM logs-* | WHERE host.name == "ws-01"',
            "FROM logs-* | STATS n = COUNT(*)",
        ]
    )
    assert found.hosts is None and not found.unparsed
    assert "whole scope" in searched_sentence(found)


def test_every_query_constrained_is_the_union() -> None:
    found = combine_host_search(
        [
            'WHERE host.name == "ws-01"',
            'WHERE host.name IN ("ws-02")',
        ]
    )
    assert found.hosts == frozenset({"ws-01", "ws-02"})
    assert searched_sentence(found) == "Searched hosts: ws-01, ws-02."


def test_an_unparsed_filter_wins() -> None:
    found = combine_host_search(['WHERE host.name == "ws-01"', 'WHERE host.name LIKE "ws*"'])
    assert found.unparsed
    assert "did not read" in searched_sentence(found)


def test_no_query_is_stated() -> None:
    assert "no successful query" in searched_sentence(combine_host_search([]))
