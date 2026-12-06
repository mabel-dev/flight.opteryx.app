"""Permission handling utilities.

This module provides utilities for converting and handling permissions
between JWT format and Opteryx format.
"""

from typing import Any
from typing import Dict
from typing import List
from typing import Optional

from opteryx_access import Grant
from opteryx_access import parse_policy_claim
from opteryx_shared_services.logging import get_logger

logger = get_logger()

# There is no anonymous allowlist in this module, and there must not be one
# again. One used to live here (ANONYMOUS_EXEMPT_PAIRS, transcribed from
# odata.opteryx), but this service requires a bearer token on every call (see
# app.auth.deps), so it was dead code -- and which workspaces an unidentified
# caller may read is an access decision, which belongs to opteryx-access
# (`can_perform_action` / `implicit_access` with `identity=None`), not to a
# per-service copy that drifts from it. See `grants_from_claims` below and
# `app.flight.metadata.list_visible_datasets`.


# Some consumers namespace entitlements (authorize.opteryx uses
# "urn:opteryx:entitlement:user_admin"); the issuer currently emits them bare. Accept
# either so this does not silently stop matching if the issuer starts namespacing.
_ENTITLEMENT_URN_PREFIX = "urn:opteryx:entitlement:"


def entitlements_from_claims(claims: Dict[str, Any]) -> set:
    """Extract the caller's entitlements as a set of bare names.

    The identity store holds these as a list (`entitlements: ["user_admin",
    "data_admin"]`) but the issuer flattens them into a single comma-delimited
    `entitlement` claim. Both shapes are accepted, as is the plural key.

    Splitting on the delimiter is safe here: entitlements are multi-valued by
    definition, so a delimiter is unambiguous. The billing account is not — it has its
    own single-valued claim and is never parsed out of a delimited string.
    """
    raw = claims.get("entitlement") or claims.get("entitlements") or ()

    if isinstance(raw, str):
        values = [v for v in raw.replace(",", " ").split() if v]
    elif isinstance(raw, (list, tuple, set)):
        values = [str(v).strip() for v in raw if str(v).strip()]
    else:
        logger.warning(f"Ignoring entitlement claim of unexpected type {type(raw).__name__}")
        return set()

    return {
        v[len(_ENTITLEMENT_URN_PREFIX) :] if v.startswith(_ENTITLEMENT_URN_PREFIX) else v
        for v in values
    }


def billing_account_from_claims(claims: Dict[str, Any]) -> Optional[str]:
    """Extract the caller's billing account from the JWT `billing_account` claim.

    This used to read `scope`. It must not: `scope` is an OAuth permission list,
    written by register.opteryx as comma-separated permission words, and reading it
    as a tenant identity billed every self-service user to whatever value happened to
    be sitting there — in practice the literal "opteryx", which is simultaneously the
    house account and the name of the system workspace, so billing rows read as though
    the workspace were the payer. The issuer now emits the account as its own claim.

    A single value by definition: a caller bills to one account or to none. There is
    nothing to split and nothing to disambiguate, which is the point of the separate
    claim — the old multi-valued `scope` was silently unbillable.

    Falls back to `sub` when the claim is absent: a caller with no explicit account
    bills to themselves rather than to the house account. Note this puts identities
    and tenant account names in one namespace — a `sub` equal to a tenant's account
    name would inherit that tenant's billing rows through the Eq visibility filter.

    Returns:
        The billing account, or None if the token carries neither claim.
    """
    billing_account = claims.get("billing_account")
    if billing_account is None:
        billing_account = claims.get("sub")

    if billing_account is None:
        return None
    if not isinstance(billing_account, str):
        logger.warning(
            f"Ignoring billing account of unexpected type {type(billing_account).__name__}"
        )
        return None

    billing_account = billing_account.strip()
    return billing_account or None


# `platform.*` (billing, usage, audit) is NOT decided here. Any signed-in caller may
# read it -- an implicit floor grant in opteryx-access, which the engine applies
# itself, to views and the relations they expand to alike -- and its rows are
# filtered to the caller's billing account by `opteryx_access.visibility_filters`.
# This service only supplies the inputs. The same function odata.opteryx, the
# worker and the jobs estimator call, so the doors cannot drift apart again.


def visibility_filters_for_caller(claims: Dict[str, Any]) -> Dict[str, Any]:
    """The engine's `visibility_filters=` for this caller, as opteryx-access rules.

    The account is the token's `billing_account` claim alone -- never `sub`. A
    missing claim yields the deny-all filter, never `{}`.
    """
    from opteryx_access import visibility_filters

    return visibility_filters(
        identity=claims.get("identity"),
        billing_account=claims.get("billing_account"),
        entitlements=entitlements_from_claims(claims),
    )


def convert_policies_for_opteryx(policies: Optional[list]) -> List[Dict[str, str]]:
    """Convert JWT "policies" claim to Opteryx access_policies format.

    Accepts policies in various formats:
      - list of dicts: [{"id": ..., "role": "reader", "pattern": "benchmarks.*"}, ...]
      - list of lists/tuples: [[policy_id, role, pattern], ...]

    Returns:
        list: List of dicts in Opteryx format with "pattern", "role", and
              "policy" (the policy id, or None if the input format doesn't
              carry one) keys. Returns empty list if policies is None or empty.
    """
    if not policies:
        return []

    access_policies = []

    try:
        for p in policies:
            # dict format
            if isinstance(p, dict):
                role = p.get("role")
                pattern = p.get("pattern") or p.get("workspace") or p.get("resource")
                policy_id = p.get("id")
                if role and pattern:
                    access_policies.append({"pattern": pattern, "role": role, "policy": policy_id})
            # list/tuple format: [id, role, pattern, ...]
            elif isinstance(p, (list, tuple)) and len(p) >= 3:
                policy_id = p[0]
                role = p[1]
                pattern = p[2]
                if role and pattern:
                    access_policies.append({"pattern": pattern, "role": role, "policy": policy_id})
            # legacy/two-element tuples (role, pattern)
            elif isinstance(p, (list, tuple)) and len(p) == 2:
                role = p[0]
                pattern = p[1]
                if role and pattern:
                    access_policies.append({"pattern": pattern, "role": role, "policy": None})
    except Exception as exc:
        logger.warning(f"Failed to convert policies to Opteryx format: {exc}. Policies: {policies}")
        return []

    return access_policies


def get_access_policies_from_claims(claims: Dict[str, Any]) -> List[Dict[str, str]]:
    """Extract and convert JWT "policies" claim to Opteryx access policies.

    This function DOES NOT mutate the provided `claims` dict; it converts
    the token's "policies" claim on-the-fly and returns Opteryx-format
    access policies.

    Args:
        claims: JWT claims dict containing policies

    Returns:
        list: Access policies in Opteryx format

    Examples:
        >>> claims = {"policies": [["id", "reader", "public.*"]], "identity": "user@example.com"}
        >>> get_access_policies_from_claims(claims)
        [{"pattern": "public.*", "role": "reader"}]
    """
    policies = claims.get("policies", [])
    return convert_policies_for_opteryx(policies)


def grants_from_claims(claims: Dict[str, Any]) -> List[Grant]:
    """The caller's issued policies as opteryx-access `Grant`s.

    Converted through `get_access_policies_from_claims` first and only then
    parsed by the library, because the token's `policies` claim arrives in a
    shape the library's own parser skips (the `[id, role, pattern]` triple);
    the converter already handles every shape this service has seen, and its
    dict output is one the library accepts. What comes out is exactly what
    `opteryx_access.can_perform_action` decides from -- this function makes no
    decision of its own about what any grant is worth.
    """
    return parse_policy_claim({"policies": get_access_policies_from_claims(claims)})
