"""Row-level visibility of `platform.*`, as this service wires it.

The rule -- any signed-in caller reads `platform.*`, every row filtered to their
billing account, data_admin / opteryx_runner / xb500 exempt -- is declared once in
opteryx-access and tested there, so this door and odata's call the same function
and cannot drift (they did once, and this door served every account's rollup rows).
Pinned here: which claims this service hands the library.
"""

from fnmatch import fnmatchcase

from opteryx_access import DENY_ALL_ACCOUNT
from opteryx_access import EVERY_ACCOUNT
from opteryx_access import ROW_FILTERED_NAMESPACE

from app.auth.permissions import (
    billing_account_from_claims,
    entitlements_from_claims,
    get_access_policies_from_claims,
    visibility_filters_for_caller,
)

SCOPED = {"identity": "u", "billing_account": "acme"}


def _predicate(claims):
    return visibility_filters_for_caller(claims).get(ROW_FILTERED_NAMESPACE)


def test_every_platform_relation_is_covered_by_the_filter():
    for relation in (
        "platform.billing.charges_daily",
        "platform.billing.charges_daily_metered",
        "platform.billing.usage_daily_by_workspace",
        "platform.billing.events",
    ):
        assert fnmatchcase(relation, ROW_FILTERED_NAMESPACE), relation


def test_account_is_scoped_to_the_callers_own_account():
    assert _predicate(SCOPED) == [[("billing_account", "Eq", "acme")], [("billing_account", "Eq", EVERY_ACCOUNT)]]


def test_the_filter_reads_the_billing_account_claim_not_sub():
    assert _predicate({"identity": "acme", "sub": "acme"}) == [[("billing_account", "Eq", DENY_ALL_ACCOUNT)], [("billing_account", "Eq", EVERY_ACCOUNT)]]


def test_unknown_account_denies_rather_than_leaking():
    for claims in ({"identity": "u", "billing_account": None}, {"identity": None}, {}):
        assert _predicate(claims) == [[("billing_account", "Eq", DENY_ALL_ACCOUNT)], [("billing_account", "Eq", EVERY_ACCOUNT)]]


def test_data_admin_is_exempt_whichever_way_the_claim_is_shaped():
    for claims in (
        {"identity": "b", "billing_account": "opteryx", "entitlement": "user_admin,data_admin"},
        {"identity": "b", "billing_account": "opteryx", "entitlements": ["data_admin"]},
        {"identity": "b", "entitlement": "urn:opteryx:entitlement:data_admin"},
    ):
        assert visibility_filters_for_caller(claims) == {}


def test_other_entitlements_do_not_grant_exemption():
    claims = {"identity": "u", "billing_account": "acme", "entitlement": "user_admin"}
    assert _predicate(claims) == [[("billing_account", "Eq", "acme")], [("billing_account", "Eq", EVERY_ACCOUNT)]]
    assert "data_admin" not in entitlements_from_claims(claims)


def test_platform_jobs_are_exempt_by_identity_not_account():
    assert visibility_filters_for_caller({"identity": "xb500", "billing_account": "opteryx"}) == {}
    assert _predicate({"identity": "joocer", "billing_account": "opteryx"}) == [[("billing_account", "Eq", "opteryx")], [("billing_account", "Eq", EVERY_ACCOUNT)]]


def test_no_policies_are_appended_to_the_token():
    assert get_access_policies_from_claims({"identity": "u", "policies": []}) == []


def test_billing_account_comes_from_its_own_claim():
    """Many users bill to one account, so the account is carried explicitly rather
    than inferred from identity."""
    claims = {"sub": "bastian", "identity": "bastian", "billing_account": "acme"}
    assert billing_account_from_claims(claims) == "acme"


def test_scope_is_never_read_as_a_billing_account():
    """Regression: `scope` is an OAuth permission list, not a tenant identity."""
    assert billing_account_from_claims({"sub": "bastian", "scope": "opteryx"}) == "bastian"
    assert billing_account_from_claims({"sub": "bastian", "scope": "read,write"}) == "bastian"
    claims = {"sub": "bastian", "scope": "opteryx", "billing_account": "acme"}
    assert billing_account_from_claims(claims) == "acme"


def test_absent_account_bills_to_the_caller_themselves():
    """An unscoped individual bills to themselves, not to the house account — which
    is exactly what platform.billing.attribution resolves them to."""
    assert billing_account_from_claims({"sub": "bastian"}) == "bastian"
    assert billing_account_from_claims({"sub": "bastian", "billing_account": None}) == "bastian"


def test_unidentifiable_caller_yields_no_account():
    assert billing_account_from_claims({}) is None
    assert billing_account_from_claims({"sub": None}) is None
    assert billing_account_from_claims({"sub": "   "}) is None
    assert billing_account_from_claims({"billing_account": ["acme"]}) is None
