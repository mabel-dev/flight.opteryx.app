"""The bearer-token gate itself -- `app/auth/deps.py`.

The algorithm-confusion family (GHSA-3qf3-8w2g-rqmx) is the reason this file
exists: python-jose 3.5.0 accepted a token whose header said `alg: HS256` and
whose signature was an HMAC keyed with our *public* key, whenever the verifier
took the algorithm list from the token. The gate now uses PyJWT with the
algorithm pinned to RS256, and every refusal must be a 401, never a 500.

Hermetic: an RSA keypair is generated in-process, and the boundaries the gate
reaches for (`load_public_keys`, `get_config`) are patched at the
`app.auth.deps` namespace. Nothing here touches GCP or the network.
"""

import base64
import datetime
import hashlib
import hmac
import json
import time

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import load_pem_public_key

from app.auth import deps

ISSUER = "https://authenticate.opteryx.app"
AUDIENCE = "opteryx"
KID = datetime.datetime.now(tz=datetime.timezone.utc).strftime("%Y%m%d")  # a dated kid, so the secret store is consulted

from app.auth.errors import AuthError


def _verify(token, *, raw_header=False):
    return deps.require_bearer_token(token if raw_header else f"Bearer {token}")


def _sub(result):
    return result["identity"]


def _expect_401(token, *, raw_header=False):
    with pytest.raises(AuthError) as exc:
        _verify(token, raw_header=raw_header)
    assert exc.value.status_code == 401


def _keypair():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    public_pem = (
        key.public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode()
    )
    return private_pem, public_pem


@pytest.fixture(scope="module")
def keypair():
    return _keypair()


@pytest.fixture(scope="module")
def other_keypair():
    return _keypair()


@pytest.fixture
def signing(keypair, monkeypatch):
    private_pem, public_pem = keypair
    config = {"AUTH_URL": ISSUER, "JWT_ISSUER": ISSUER, "DATA_AUDIENCE": AUDIENCE}
    monkeypatch.setattr(deps, "get_config", lambda key, default=None: config.get(key, default))
    monkeypatch.setattr(deps, "load_public_keys", lambda kid: [public_pem])
    # No JWKS unless a test supplies one, and no cached document between tests.
    monkeypatch.setattr(deps, "_fetch_jwks", lambda auth_url, timeout=2.0: None)
    monkeypatch.setitem(deps._jwks_cache, "url", None)
    monkeypatch.setitem(deps._jwks_cache, "doc", None)
    monkeypatch.setitem(deps._jwks_cache, "fetched_at", 0.0)
    def mint(*, key=None, kid=KID, algorithm="RS256", **overrides):
        now = int(time.time())
        claims = {"sub": "ginny", "iss": ISSUER, "aud": AUDIENCE, "exp": now + 3600, "iat": now}
        claims.update(overrides)
        claims = {k: v for k, v in claims.items() if v is not None}
        return jwt.encode(claims, key or private_pem, algorithm=algorithm, headers={"kid": kid})

    return mint


def _b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=")


def _hand_built(header, claims, signature=b""):
    signing_input = _b64(json.dumps(header).encode()) + b"." + _b64(json.dumps(claims).encode())
    return signing_input, (signing_input + b"." + _b64(signature)).decode()


def _claims():
    now = int(time.time())
    return {"sub": "bastian", "iss": ISSUER, "aud": AUDIENCE, "exp": now + 3600, "iat": now}


def test_a_properly_signed_token_is_accepted(signing):
    assert _sub(_verify(signing())) == "ginny"


def test_no_authorization_header_is_401(signing):
    _expect_401(None, raw_header=True)


@pytest.mark.parametrize("token", ["not-a-jwt", "a.b.c", "", "...."])
def test_a_malformed_token_is_401_not_500(signing, token):
    _expect_401(token)


def test_a_token_signed_by_the_wrong_key_is_401(signing, other_keypair):
    _expect_401(signing(key=other_keypair[0]))


def test_a_token_with_a_tampered_payload_is_401(signing):
    header, _, signature = signing().split(".")
    payload = _b64(json.dumps(_claims()).encode()).decode()
    _expect_401(f"{header}.{payload}.{signature}")


def test_an_unsigned_token_is_401(signing):
    _, token = _hand_built({"alg": "none", "typ": "JWT", "kid": KID}, _claims())
    _expect_401(token)


@pytest.mark.parametrize("encoding", ["PEM", "DER"])
def test_a_token_hmac_signed_with_our_public_key_is_401(signing, keypair, monkeypatch, encoding):
    """GHSA-3qf3-8w2g-rqmx, the real attack: the public key is public, so sign
    `alg: HS256` with it as the HMAC secret. python-jose 3.5.0 accepted that
    whenever the key was DER and the verifier took `alg` from the token."""
    _, public_pem = keypair
    key = public_pem.encode()
    if encoding == "DER":
        key = load_pem_public_key(key).public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    monkeypatch.setattr(deps, "load_public_keys", lambda kid: [key])
    signing_input, _ = _hand_built({"alg": "HS256", "typ": "JWT", "kid": KID}, _claims())
    signature = hmac.new(key, signing_input, hashlib.sha256).digest()
    _expect_401((signing_input + b"." + _b64(signature)).decode())


def test_only_rs256_is_accepted():
    assert list(deps.ALLOWED_ALGORITHMS) == ["RS256"]


def test_a_token_from_another_issuer_is_401(signing):
    _expect_401(signing(iss="https://evil.example"))


def test_a_token_for_another_audience_is_401(signing):
    _expect_401(signing(aud="someone-else"))


def test_an_expired_token_is_401(signing):
    _expect_401(signing(exp=int(time.time()) - 60))


def test_a_token_with_no_expiry_is_401(signing):
    _expect_401(signing(exp=None))


def test_a_token_not_yet_valid_is_401(signing):
    _expect_401(signing(nbf=int(time.time()) + 3600))


def test_no_public_key_available_is_401_not_a_bypass(signing, monkeypatch):
    monkeypatch.setattr(deps, "load_public_keys", lambda kid: [])
    _expect_401(signing())


# --------------------------------------------------------------------------
# The JWKS path: a kid the secret store does not hold is verified against the
# auth server's published keys, under the same pinned algorithm.
# --------------------------------------------------------------------------


def _jwks_for(public_pem, kid=KID):
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(load_pem_public_key(public_pem.encode())))
    return {"keys": [{**jwk, "kid": kid, "use": "sig", "alg": "RS256"}]}


@pytest.fixture
def jwks_only(signing, keypair, monkeypatch):
    monkeypatch.setattr(deps, "load_public_keys", lambda kid: [])
    monkeypatch.setattr(deps, "_fetch_jwks", lambda auth_url, timeout=2.0: _jwks_for(keypair[1]))
    return signing


def test_a_token_verified_against_the_jwks_is_accepted(jwks_only):
    assert _sub(_verify(jwks_only())) == "ginny"


def test_a_token_whose_kid_is_not_in_the_jwks_is_401(jwks_only):
    _expect_401(jwks_only(kid="19990101"))


def test_a_token_signed_by_the_wrong_key_is_401_against_the_jwks(jwks_only, other_keypair):
    _expect_401(jwks_only(key=other_keypair[0]))


def test_a_token_hmac_signed_with_the_published_key_is_401_against_the_jwks(jwks_only, keypair):
    _, public_pem = keypair
    key = load_pem_public_key(public_pem.encode()).public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    signing_input, _ = _hand_built({"alg": "HS256", "typ": "JWT", "kid": KID}, _claims())
    signature = hmac.new(key, signing_input, hashlib.sha256).digest()
    _expect_401((signing_input + b"." + _b64(signature)).decode())
