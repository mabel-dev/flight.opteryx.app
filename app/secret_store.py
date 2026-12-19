"""Read-only lookup of JWT signing *public* keys from GCP Secret Manager.

The auth service publishes each day's public key as a version of the secret
`<YYYYMMDD>-public`, with a JSON payload `{"kid": ..., "pem": ..., "expires": ...}`.
This service only ever reads those public halves; it never creates secrets
and never reads private key material.

The project is taken from `GCP_PROJECT_ID`, `GCP_PROJECT` or
`GOOGLE_CLOUD_PROJECT`, falling back to the GCE/Cloud Run metadata server.
"""

import datetime
import json
import os
import time
from functools import lru_cache
from typing import Optional

import requests
from google.api_core import exceptions as gcp_exceptions  # type: ignore
from google.cloud import secretmanager  # type: ignore
from opteryx.utils.dates import parse_iso


@lru_cache(maxsize=1)
def _metadata_project() -> Optional[str]:
    """Try to retrieve the project-id from GCE/Cloud Run metadata server.

    Returns None if metadata is not reachable or the request fails.
    """
    try:
        # Metadata server requires the header Metadata-Flavor: Google
        r = requests.get(
            "http://metadata.google.internal/computeMetadata/v1/project/project-id",
            headers={"Metadata-Flavor": "Google"},
            timeout=0.5,
        )
        if r.status_code == 200:
            return r.text.strip()
    except Exception:
        return None
    return None


@lru_cache(maxsize=1)
def _detect_project() -> Optional[str]:
    """Return the GCP project id string from common environment variables.

    Checks common variants used in the repo: `GCP_PROJECT_ID`, `GCP_PROJECT`, and
    `GOOGLE_CLOUD_PROJECT`.
    """
    env = (
        os.environ.get("GCP_PROJECT_ID")
        or os.environ.get("GCP_PROJECT")
        or os.environ.get("GOOGLE_CLOUD_PROJECT")
    )
    if env:
        return env
    # Fall back to metadata server if available
    return _metadata_project()


@lru_cache(maxsize=1)
def get_secret_backend() -> tuple[str, Optional[object], Optional[str]]:
    """Return (backend_name, client, project) for the secret store.

    This factory abstracts the creation of a backend client (GCP SME client)
    from the store/load logic. The backend name is either 'gcp' or 'fs'. The
    client is either the GCP Secret Manager client or None. The project value
    is the resolved GCP project id.
    """
    project = _detect_project()
    if not project:
        raise RuntimeError(
            "GCP project could not be detected. Ensure GCP_PROJECT.* env vars are set or metadata server is reachable."
        )
    client = secretmanager.SecretManagerServiceClient()
    return ("gcp", client, project)


def _date_secret_id_for_kid(kid: str, suffix: str) -> str:
    """Return a secret id string for the daily secret corresponding to `kid` and suffix.

    For example, kid=20251126 and suffix=private -> '20251126-private'.
    """
    # Validate format; if invalid, fall back to today's date string
    try:
        _ = datetime.datetime.strptime(kid, "%Y%m%d")
        return f"{kid}-{suffix}"
    except Exception:
        return f"{datetime.date.today().strftime('%Y%m%d')}-{suffix}"


# kid -> every enabled public key (PEM) for that kid, oldest first. Only a
# non-empty answer is cached, never a miss. It was (lru_cache), and on
# 2026-12-16 one miss for the day's new kid, a lookup that ran before its
# secret was readable or hit a transient Secret Manager error, made every
# instance that saw it reject every token signed that day until it restarted.
_PUBLIC_KEYS: "dict[str, tuple]" = {}
_PUBLIC_KEYS_MAX = 16
# kid -> time.monotonic() of the last re-read forced by a signature mismatch.
_PUBLIC_KEYS_REFRESHED: "dict[str, float]" = {}
_PUBLIC_KEYS_REFRESH_SECONDS = 30.0


def load_public_keys(kid: str, *, refresh: bool = False) -> list:
    """Every enabled, unexpired public key (PEM) for `kid`, oldest first.

    A kid can hold more than one version: on 2026-12-16 and 2026-12-19 racing
    authenticate instances each wrote one. Only one of them signs, and a
    verifier that kept a single version per kid (the newest, as this did)
    rejected every token that day. So the verifier keeps them all and tries
    each (`decode_with_public_keys`). `refresh=True` re-reads Secret Manager
    instead of answering from the cache.
    """
    if not refresh and kid in _PUBLIC_KEYS:
        return list(_PUBLIC_KEYS[kid])
    pems = _load_public_keys_uncached(kid)
    if pems:
        _PUBLIC_KEYS.pop(kid, None)
        _PUBLIC_KEYS[kid] = tuple(pems)
        while len(_PUBLIC_KEYS) > _PUBLIC_KEYS_MAX:
            _PUBLIC_KEYS.pop(next(iter(_PUBLIC_KEYS)))
    return list(pems)


def _clear_public_keys() -> None:
    _PUBLIC_KEYS.clear()
    _PUBLIC_KEYS_REFRESHED.clear()


load_public_keys.cache_clear = _clear_public_keys  # type: ignore[attr-defined]


def decode_with_public_keys(kid: str, keys: list, decode, signature_errors: tuple):
    """`decode(pem)` with the first of `kid`'s public keys whose signature matches.

    `keys` is what `load_public_keys(kid)` returned. A `signature_errors`
    failure means "not this key", so the next one is tried; any other error
    (expired, wrong audience...) means the signature matched and is raised as
    it is. When no cached key matches, Secret Manager is re-read once (at most
    every `_PUBLIC_KEYS_REFRESH_SECONDS` per kid) in case a version appeared
    after the cache was filled, so the cache can never pin the wrong key.
    Raises the last signature error when nothing matches.
    """
    tried: set = set()
    last: Optional[BaseException] = None
    for pem in keys:
        tried.add(pem)
        try:
            return decode(pem)
        except signature_errors as exc:
            last = exc
    now = time.monotonic()
    if now - _PUBLIC_KEYS_REFRESHED.get(kid, float("-inf")) >= _PUBLIC_KEYS_REFRESH_SECONDS:
        _PUBLIC_KEYS_REFRESHED[kid] = now
        try:
            fresh = load_public_keys(kid, refresh=True)
        except Exception:  # Secret Manager unreachable: keep the verdict we have
            fresh = []
        for pem in fresh:
            if pem in tried:
                continue
            tried.add(pem)
            try:
                return decode(pem)
            except signature_errors as exc:
                last = exc
    if last is None:
        raise LookupError(f"no public key for kid {kid!r}")
    raise last


def _load_public_keys_uncached(kid: str) -> list:
    """Every enabled, unexpired public key (PEM) for `kid`, oldest first.

    Never creates secrets; returns [] when there is none.
    """
    _, client, project = get_secret_backend()

    pub_secret_id = _date_secret_id_for_kid(kid, "public")
    parent = f"projects/{project}/secrets/{pub_secret_id}"
    # List versions; if resource is missing, do not attempt to create it
    try:
        versions = client.list_secret_versions(request={"parent": parent})
    except gcp_exceptions.NotFound:
        return []
    except gcp_exceptions.GoogleAPICallError:
        return []

    vers = [v for v in versions]
    pems: list = []
    try:
        vers.sort(key=lambda v: v.create_time)
    except Exception:
        pass
    for v in vers:
        if getattr(v, "state", None) and getattr(v.state, "name", "") != "ENABLED":
            continue
        try:
            raw = client.access_secret_version(request={"name": v.name}).payload.data
        except gcp_exceptions.GoogleAPICallError:
            continue
        try:
            payload = raw.decode()
        except UnicodeDecodeError:
            # fallback if decoding fails
            continue
        try:
            data = json.loads(payload)
        except json.JSONDecodeError:
            continue
        if data.get("kid") != kid:
            continue
        expires = data.get("expires")
        if expires:
            exp_dt = parse_iso(expires)
            if exp_dt and exp_dt < datetime.datetime.utcnow():
                continue
        pem = data.get("pem")
        if pem and pem not in pems:
            pems.append(pem)
    return pems
