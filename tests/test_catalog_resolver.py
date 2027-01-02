"""app.catalog_resolver: a workspace bound to another catalog is read from there."""

from types import SimpleNamespace

import app.catalog_resolver as catalog_resolver
import app.flight.query  # noqa: F401 - installs the resolvers
import opteryx.connectors as connectors
import pytest
from opteryx.connectors import OpteryxConnector
from opteryx_catalog import OpteryxCatalog
from opteryx_catalog.security import kms
from opteryx_iceberg import IcebergMetastore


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
        ),
    )
    monkeypatch.setattr(kms, "decrypt_secret", lambda ciphertext, key: b"PLAINTEXT-SECRET")
    resolution = catalog_resolver.resolve_workspace("lake")
    assert resolution.config["catalog"] is IcebergMetastore
    assert resolution.config["auth"] == {"scope": "all", "credential": "PLAINTEXT-SECRET"}
    assert resolution.version == 7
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
