"""Whether a CycloneDX document was signed with a key that the caller trusts.

Two forms: a signature inside of the document (JSF, which CycloneDX uses), and one in a
file of its own over the exact bytes (`cosign sign-blob --key`, `cyclonedx-cli sign file`).

Trust comes from the key that the caller gives.  A key inside of the document proves
nothing: whoever changes the document can sign it again with a key of their own.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
from contextlib import suppress
from typing import TYPE_CHECKING, Any, Literal

from pydantic import BaseModel, Field

from aibom.redaction import redact_secrets

if TYPE_CHECKING:
    from cryptography.hazmat.primitives.asymmetric.types import PublicKeyTypes

MAX_KEY_BYTES = 64 * 1024
MAX_SIGNERS = 20  # each one needs the whole document once more
MIN_RSA_BITS = 2048

SignatureStatus = Literal["unsigned", "not_verified", "failed", "verified"]


class SignatureError(ValueError):
    """The key or the signature file cannot be used; the text is safe to show."""


class SignatureCheck(BaseModel):
    status: SignatureStatus = Field(
        description="unsigned | not_verified (signed, but nothing was proven) | failed (does "
        "not match the content) | verified (made with the given key)"
    )
    reason: str
    form: Literal["embedded", "detached"] | None = None
    algorithm: str | None = None
    key_id: str | None = Field(default=None, description="As the document states it.")
    signatures: int = 0
    trusted_key: str | None = Field(
        default=None, description="SHA-256 of the given public key (DER), if it verified."
    )


# -- keys --------------------------------------------------------------------------------


def load_key(data: bytes) -> PublicKeyTypes:
    """A public key in PEM."""
    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    from cryptography.hazmat.primitives.serialization import load_pem_public_key

    if len(data) > MAX_KEY_BYTES:
        raise SignatureError("the key file is too large")
    if b"PRIVATE KEY" in data:
        raise SignatureError("this is a private key; give the public one and keep this secret")
    if b"BEGIN CERTIFICATE" in data:
        raise SignatureError(
            "certificates are not checked; take the key out of one that you trust: "
            "openssl x509 -in cert.pem -pubkey -noout"
        )
    try:
        key = load_pem_public_key(data)
    except (ValueError, UnsupportedAlgorithm):
        raise SignatureError("the key file is not a public key in PEM format") from None
    if isinstance(key, rsa.RSAPublicKey) and key.key_size < MIN_RSA_BITS:
        raise SignatureError(f"the RSA key has less than {MIN_RSA_BITS} bits")
    if isinstance(key, ec.EllipticCurvePublicKey) and key.curve.name not in _CURVES:
        raise SignatureError("the curve of this key is not supported")
    if not _kind(key):
        raise SignatureError("this kind of key is not supported")
    return key


_CURVES = {"secp256r1": ("ES256", 32), "secp384r1": ("ES384", 48), "secp521r1": ("ES512", 66)}


def _kind(key: PublicKeyTypes) -> set[str]:
    """The algorithms that a key is for; the document cannot choose another one."""
    from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa

    if isinstance(key, rsa.RSAPublicKey):
        return {"RS256", "RS384", "RS512", "PS256", "PS384", "PS512"}
    if isinstance(key, ec.EllipticCurvePublicKey):
        return {_CURVES[key.curve.name][0]} if key.curve.name in _CURVES else set()
    if isinstance(key, ed25519.Ed25519PublicKey):
        return {"Ed25519"}
    return {"Ed448"} if isinstance(key, ed448.Ed448PublicKey) else set()


def _der(key: PublicKeyTypes) -> bytes:
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    return key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)


def _fingerprint(key: PublicKeyTypes) -> str:
    return "sha256:" + hashlib.sha256(_der(key)).hexdigest()


def _from_jwk(jwk: Any) -> PublicKeyTypes | None:
    """The key inside of a signature, or None if it is not one."""
    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa

    curves: dict[str, ec.EllipticCurve] = {
        "P-256": ec.SECP256R1(), "P-384": ec.SECP384R1(), "P-521": ec.SECP521R1()}
    try:
        kind = jwk["kty"]
        if kind == "RSA":
            n, e = (int.from_bytes(_b64url(jwk[part]), "big") for part in ("n", "e"))
            return rsa.RSAPublicNumbers(e, n).public_key()
        if kind == "EC":
            x, y = (int.from_bytes(_b64url(jwk[part]), "big") for part in ("x", "y"))
            return ec.EllipticCurvePublicNumbers(x, y, curves[jwk["crv"]]).public_key()
        if kind == "OKP" and jwk["crv"] == "Ed25519":
            return ed25519.Ed25519PublicKey.from_public_bytes(_b64url(jwk["x"]))
        if kind == "OKP" and jwk["crv"] == "Ed448":
            return ed448.Ed448PublicKey.from_public_bytes(_b64url(jwk["x"]))
    except (ValueError, TypeError, KeyError, UnsupportedAlgorithm):
        return None
    return None


def _b64url(text: Any) -> bytes:
    if not isinstance(text, str) or "=" in text:
        raise ValueError("not base64url")
    return base64.b64decode(text + "=" * (-len(text) % 4), altchars=b"-_", validate=True)


# -- in the document ---------------------------------------------------------------------


def check_embedded(document: dict[str, Any], key: PublicKeyTypes | None) -> SignatureCheck:
    """Check the signature of the whole document."""
    outer = document.get("signature")
    if not isinstance(outer, dict):
        return SignatureCheck(status="unsigned", reason="the document has no signature")
    form = next((name for name in ("signers", "chain") if isinstance(outer.get(name), list)), None)
    signers = outer[form] if form else [outer]
    signers = [item for item in signers if isinstance(item, dict)]
    first = signers[0] if signers else {}
    result = SignatureCheck(
        status="not_verified", reason="", form="embedded", signatures=len(signers),
        algorithm=_text(first.get("algorithm")), key_id=_text(first.get("keyId")),
    )
    if not signers:
        result.reason = "there is no signature in the signature element"
        return result
    if len(signers) > MAX_SIGNERS:
        result.reason = f"more than {MAX_SIGNERS} signatures"
        return result
    if any("excludes" in item for item in (outer, *signers)):
        # The list itself is not signed, so anyone can add what they changed.
        result.reason = "the signature leaves parts of the document out ('excludes')"
        return result

    wrong = other_key = consistent = False
    unsupported: set[str] = set()
    for index, signer in enumerate(signers):
        algorithm = str(signer.get("algorithm"))
        if algorithm not in _ALGORITHMS:
            unsupported.add(_text(algorithm) or "?")
            continue
        payload = _signed_bytes(document, form, signers, index)
        if payload is None:
            result.reason = "the document has a value that RFC 8785 cannot represent"
            return result
        try:
            value = _b64url(signer.get("value"))
        except (ValueError, binascii.Error):
            wrong = True
            continue
        if key is not None and _matches(key, algorithm, value, payload):
            result.status, result.trusted_key = "verified", _fingerprint(key)
            result.algorithm, result.key_id = algorithm, _text(signer.get("keyId"))
            result.reason = "made with the given key, over the whole document"
            return result
        if "publicKey" in signer:
            own = _from_jwk(signer["publicKey"])
            if own is None or not _matches(own, algorithm, value, payload):
                wrong = True
            else:
                consistent = other_key = True
        elif key is not None and algorithm in _kind(key):
            wrong = True
        elif key is not None:
            other_key = True
    if wrong:
        result.status = "failed"
        result.reason = (
            "it does not match the content" if key is None or not other_key
            else "a signature does not match the content, and none was made with the given key"
        )
    elif other_key and key is not None:
        result.reason = "it was made with another key than the given one"
    elif unsupported:
        result.reason = f"the algorithm is not supported: {', '.join(sorted(unsupported))}"
    elif consistent:
        result.reason = (
            "it matches the key inside of the document, which anyone could have put there; "
            "give the key of the publisher with --key"
        )
    else:
        result.reason = "no key to check it with; give the key of the publisher with --key"
    return result


def _signed_bytes(
    document: dict[str, Any], form: str | None, signers: list[dict[str, Any]], index: int
) -> bytes | None:
    """What a signature covers: everything but its own value, in the form of RFC 8785.

    One of several ``signers`` does not see the others; a link of a ``chain`` covers the
    links before it.
    """
    import rfc8785

    own = {name: value for name, value in signers[index].items() if name != "value"}
    outer: dict[str, Any] = own
    if form == "signers":
        outer = {form: [own]}
    elif form == "chain":
        outer = {form: [*signers[:index], own]}
    try:
        return rfc8785.dumps({**document, "signature": outer})
    except (rfc8785.CanonicalizationError, RecursionError):
        return None


#: Name of the hash, and for RSA whether the padding is PSS.
_ALGORITHMS: dict[str, tuple[str, bool]] = {
    "RS256": ("SHA256", False), "RS384": ("SHA384", False), "RS512": ("SHA512", False),
    "PS256": ("SHA256", True), "PS384": ("SHA384", True), "PS512": ("SHA512", True),
    "ES256": ("SHA256", False), "ES384": ("SHA384", False), "ES512": ("SHA512", False),
    "Ed25519": ("", False), "Ed448": ("", False),
}


def _matches(key: PublicKeyTypes, algorithm: str, signature: bytes, payload: bytes) -> bool:
    """One signature in the encoding of RFC 7518."""
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

    if algorithm not in _kind(key):
        return False
    if isinstance(key, ec.EllipticCurvePublicKey):
        size = _CURVES[key.curve.name][1]
        if len(signature) != 2 * size:
            return False
        r, s = (int.from_bytes(part, "big") for part in (signature[:size], signature[size:]))
        signature = encode_dss_signature(r, s)
    name, pss = _ALGORITHMS[algorithm]
    return _verify(key, signature, payload, name, pss=pss)


def _verify(
    key: PublicKeyTypes, signature: bytes, payload: bytes, hash_name: str, *, pss: bool = False
) -> bool:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, padding, rsa

    digest: dict[str, hashes.HashAlgorithm] = {
        "SHA256": hashes.SHA256(), "SHA384": hashes.SHA384(), "SHA512": hashes.SHA512()}
    try:
        if isinstance(key, rsa.RSAPublicKey):
            chosen = digest[hash_name]
            pad = (
                padding.PSS(padding.MGF1(chosen), chosen.digest_size) if pss
                else padding.PKCS1v15()
            )
            key.verify(signature, payload, pad, chosen)
        elif isinstance(key, ec.EllipticCurvePublicKey):
            key.verify(signature, payload, ec.ECDSA(digest[hash_name]))
        elif isinstance(key, ed25519.Ed25519PublicKey | ed448.Ed448PublicKey):
            key.verify(signature, payload)
        else:
            return False
    except (InvalidSignature, ValueError):
        return False
    return True


def _text(value: Any) -> str | None:
    """Something of the document that is shown."""
    return redact_secrets(value[:120]) if isinstance(value, str) else None


# -- next to the document ----------------------------------------------------------------


def check_detached(data: bytes, signature: bytes, key: PublicKeyTypes) -> SignatureCheck:
    """Check a signature over the exact bytes: base64 text, or the plain signature."""
    from cryptography.hazmat.primitives.asymmetric import ec, rsa

    if not signature or len(signature) > MAX_KEY_BYTES:
        raise SignatureError("the signature file is empty or too large")
    forms = [signature]
    with suppress(ValueError, binascii.Error):
        forms.append(base64.b64decode(b"".join(signature.split()), validate=True))
    hash_name = "SHA256"
    if isinstance(key, ec.EllipticCurvePublicKey):
        hash_name = _ALGORITHMS[_CURVES[key.curve.name][0]][0]
    result = SignatureCheck(
        status="failed", reason="it does not match this file and the given key",
        form="detached", signatures=1,
        algorithm=f"RSA with {hash_name}" if isinstance(key, rsa.RSAPublicKey)
        else f"ECDSA with {hash_name}" if isinstance(key, ec.EllipticCurvePublicKey)
        else next(iter(_kind(key))),
    )
    if any(_verify(key, form, data, hash_name) for form in forms):
        result.status, result.trusted_key = "verified", _fingerprint(key)
        result.reason = "made with the given key, over the exact file"
    return result
