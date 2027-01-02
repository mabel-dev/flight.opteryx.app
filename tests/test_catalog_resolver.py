"""app.catalog_resolver: a workspace bound to another catalog is read from there."""

import inspect
from types import SimpleNamespace

import app.catalog_resolver as catalog_resolver
import app.flight.query  # noqa: F401 - installs the resolvers
import opteryx.connectors as connectors
import pytest
from opteryx.connectors import OpteryxConnector
from opteryx_catalog import OpteryxCatalog
from opteryx_catalog.security import kms
from opteryx_iceberg import IcebergMetastore


ACCOUNT = "ws-1@opteryx-workspaces.iam.gserviceaccount.com"
ANOTHERS = "ws-2@opteryx-workspaces.iam.gserviceaccount.com"


def _bind(monkeypatch, binding):
    monkeypatch.setattr(catalog_resolver, "_catalogs_firestore", lambda: None)
    monkeypatch.setattr(catalog_resolver, "read_catalog_binding", lambda client, name: binding)


def test_queries_use_the_resolvers():
    """Without them a bound workspace answers every query with no rows and no error."""
    installed = list(vars(connectors).values())
    assert catalog_resolver.resolve_workspace in installed
    assert catalog_resolver.resolve_workspace_settings in installed


def test_an_unbound_workspace_keeps_the_native_catalog(monkeypatch):
    _bind(monkeypatch, None)
    resolution = catalog_resolver.resolve_workspace("samples")
    assert resolution.connector is OpteryxConnector
    assert resolution.config["catalog"] is OpteryxCatalog


def test_a_bound_workspace_is_read_from_its_own_catalog(monkeypatch):
    stored = {"uri": "https://catalog.example/api", "auth": {"scope": "all"}}
    _bind(
        monkeypatch,
        SimpleNamespace(
            kind="iceberg",
            config=stored,
            auth_mode="stored",
            ciphertext="envelope",
            kms_key="key",
            inject_as="auth.credential",
            preserve_sql_case=False,
            version=7,
            google_service_account=ACCOUNT,
        ),
    )
    monkeypatch.setattr(kms, "decrypt_secret", lambda ciphertext, key: b"PLAINTEXT-SECRET")
    resolution = catalog_resolver.resolve_workspace("lake")
    assert resolution.config["catalog"] is IcebergMetastore
    assert resolution.config["auth"] == {"scope": "all", "credential": "PLAINTEXT-SECRET"}
    assert resolution.config["google_service_account"] == ACCOUNT
    assert resolution.version == f"7:{ACCOUNT}"
    assert stored["auth"] == {"scope": "all"}
    # Its settings stay in the Opteryx catalog.
    settings = catalog_resolver.resolve_workspace_settings("lake")
    assert settings.config["catalog"] is OpteryxCatalog


def test_a_binding_that_cannot_be_read_is_an_error(monkeypatch):
    def unreadable(client, name):
        raise RuntimeError("no answer")

    monkeypatch.setattr(catalog_resolver, "_catalogs_firestore", lambda: None)
    monkeypatch.setattr(catalog_resolver, "read_catalog_binding", unreadable)
    with pytest.raises(catalog_resolver.CatalogResolutionError):
        catalog_resolver.resolve_workspace("lake")
    _bind(monkeypatch, SimpleNamespace(kind="unheard_of"))
    with pytest.raises(catalog_resolver.CatalogResolutionError):
        catalog_resolver.resolve_workspace("lake")


def _binding(**changes):
    fields = {
        "kind": "iceberg",
        "config": {},
        "auth_mode": "ambient",
        "preserve_sql_case": False,
        "version": 7,
        "google_service_account": None,
    }
    return SimpleNamespace(**{**fields, **changes})


@pytest.mark.parametrize("recorded", [ACCOUNT, None])
def test_a_customer_cannot_name_the_google_account(monkeypatch, recorded):
    """Not in their config and not as their secret: another's would open another's catalog."""
    monkeypatch.setattr(kms, "decrypt_secret", lambda ciphertext, key: ANOTHERS.encode())
    named = {"config": {"google_service_account": ANOTHERS}}
    secret = {
        "auth_mode": "stored",
        "ciphertext": "envelope",
        "kms_key": "key",
        "inject_as": "google_service_account",
    }
    for attempt in (named, secret):
        _bind(monkeypatch, _binding(google_service_account=recorded, **attempt))
        config = catalog_resolver.resolve_workspace("lake").config
        assert config["google_service_account"] == recorded


def test_changing_the_google_account_replaces_the_cached_connector(monkeypatch):
    versions = set()
    for account in (None, ACCOUNT, ANOTHERS):
        _bind(monkeypatch, _binding(google_service_account=account))
        versions.add(catalog_resolver.resolve_workspace("lake").version)
    assert len(versions) == 3


def test_other_kinds_are_not_given_a_google_account(monkeypatch):
    """Their connectors do not take one."""
    _bind(monkeypatch, _binding(kind="postgres", google_service_account=ACCOUNT))
    assert "google_service_account" not in catalog_resolver.resolve_workspace("lake").config


def test_the_iceberg_catalog_takes_the_google_account():
    """Passed on every Iceberg query, None included."""
    assert "google_service_account" in inspect.signature(IcebergMetastore.__init__).parameters
