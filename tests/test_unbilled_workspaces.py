"""Reads of the `public` workspace are free over Flight SQL.

Which workspaces are free is `opteryx_shared_services.billing.unbilled`, the
platform's one rule; `session_for_claims` passes it to the engine as
`opteryx.session(unbilled_workspaces=...)` and the engine's meter applies it
(opteryx-core `planner/data_processed.py`, UNBILLED WORKSPACES). The first
tests pin that Flight passes it; the rest run the real engine through Flight's
own session builder against two local workspaces, `public` and a private one.

Only a catalog-backed connector carries a resolved workspace. The local
`DiskConnector` used here does not, so its tables are given one - the first
segment of the dataset they read - which is the property the meter reads.
"""

import re

import pyarrow as pa
import pyarrow.parquet as pq
import pytest

from opteryx_shared_services.billing.unbilled import unbilled_workspaces

from app.flight import query

CLAIMS = {
    "identity": "alice",
    "policies": [{"pattern": "*", "role": "owner"}],
    "billing_account": "acct-1",
}


# --- Flight passes the rule ---------------------------------------------------


def test_session_for_claims_passes_the_shared_unbilled_workspaces(monkeypatch):
    seen = {}
    real_session = query.opteryx.session

    def _capture(**kwargs):
        seen.update(kwargs)
        return real_session(**kwargs)

    monkeypatch.setattr(query.opteryx, "session", _capture)

    session = query.session_for_claims(CLAIMS)

    assert seen["unbilled_workspaces"] == unbilled_workspaces()
    assert "public" in seen["unbilled_workspaces"]
    assert session.context.unbilled_workspaces == frozenset(unbilled_workspaces())


def test_sql_cannot_change_the_unbilled_set():
    """The set is a session argument, not a variable a caller's SQL can SET."""
    session = query.session_for_claims(CLAIMS)
    assert "unbilled_workspaces" not in session.context.variables._variables


# --- the real engine, through Flight's session builder ------------------------


@pytest.fixture
def workspaces(tmp_path, monkeypatch):
    """`public.security.nvd` and `acme.assets.hosts` as local parquet, each
    table reporting the workspace it was read from."""
    from opteryx import connectors
    from opteryx.connectors import DiskConnector
    from opteryx.connectors.filesystem_connector import FileSystemTable

    pq.write_table(
        pa.table({"cve": [f"CVE-2026-{i:04d}" for i in range(500)], "score": [i % 10 for i in range(500)]}),
        _mkdir(tmp_path / "public" / "security" / "nvd") / "data.parquet",
    )
    pq.write_table(
        pa.table({"host": [f"h{i}" for i in range(50)], "cve": [f"CVE-2026-{i:04d}" for i in range(50)]}),
        _mkdir(tmp_path / "acme" / "assets" / "hosts") / "data.parquet",
    )
    monkeypatch.chdir(tmp_path)
    # These workspaces are folders: they have no entry in the Opteryx catalog to look up.
    monkeypatch.setattr(connectors, "_workspace_resolver", None)
    monkeypatch.setattr(connectors, "_workspace_settings_resolver", None)
    monkeypatch.setattr(
        FileSystemTable,
        "workspace",
        property(lambda self: re.split(r"[./\\]", str(self.dataset).lstrip("./"))[0]),
        raising=False,
    )
    for name in ("public", "acme"):
        monkeypatch.setitem(connectors._storage_prefixes, name, {"connector": DiskConnector, "prefix": name})
        connectors._connector_cache.pop(name, None)
        connectors._connector_versions.pop(name, None)
    yield
    for name in ("public", "acme"):
        connectors._connector_cache.pop(name, None)
        connectors._connector_versions.pop(name, None)


def _mkdir(path):
    path.mkdir(parents=True)
    return path


def _billed(sql: str) -> dict:
    session = query.session_for_claims(CLAIMS)
    for _ in session.execute_to_morsels(sql):
        pass
    return session.telemetry


def test_a_public_only_read_bills_nothing(workspaces):
    telemetry = _billed("SELECT cve, score FROM public.security.nvd")

    assert telemetry["billing_bytes"] == 0
    # Read is a measurement, not a charge: still recorded.
    assert telemetry["read_bytes"] > 0


def test_a_private_read_is_still_billed(workspaces):
    from opteryx.planner.data_processed import MINIMUM_BILLED_BYTES

    assert _billed("SELECT host FROM acme.assets.hosts")["billing_bytes"] >= MINIMUM_BILLED_BYTES


def test_public_joined_to_private_bills_only_the_private_side(workspaces):
    from opteryx.planner.data_processed import MINIMUM_BILLED_BYTES

    sql = (
        "SELECT h.host, n.score FROM acme.assets.hosts AS h "
        "INNER JOIN public.security.nvd AS n ON h.cve = n.cve"
    )
    joined = _billed(sql)
    private_only = _billed("SELECT host, cve FROM acme.assets.hosts")

    # The statement minimum still applies, and the public side adds nothing.
    assert joined["billing_bytes"] >= MINIMUM_BILLED_BYTES
    assert joined["billing_bytes"] == private_only["billing_bytes"]
