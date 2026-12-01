from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from typing import Iterable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, ed448, padding, rsa


def _p1363_to_der(signature: bytes, component_size: int) -> bytes:
    if len(signature) != component_size * 2:
        raise ValueError("ECDSA JWT signature has the wrong length")
    r = int.from_bytes(signature[:component_size], "big")
    s = int.from_bytes(signature[component_size:], "big")
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
    return encode_dss_signature(r, s)


def _b64decode(segment: str) -> bytes:
    return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))


def inspect_jwt(token: str) -> dict:
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise ValueError("JWT must contain exactly three dot-separated segments")
    try:
        header = json.loads(_b64decode(parts[0]))
        payload = json.loads(_b64decode(parts[1]))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ValueError("JWT contains malformed JSON") from exc
    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise ValueError("JWT header and payload must be JSON objects")
    status = {}
    if "exp" in payload:
        try:
            status["expired"] = time.time() > float(payload["exp"])
            status["expires_at"] = payload["exp"]
        except (TypeError, ValueError):
            status["expiration_error"] = "exp is not a numeric timestamp"
    status.update({"header": header, "payload": payload, "algorithm": header.get("alg"),
                   "issuer": payload.get("iss"), "audience": payload.get("aud")})
    return status


def verify_jwt(token: str, key: bytes, allowed_algorithms: Iterable[str]) -> bool:
    allowed = set(allowed_algorithms)
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise ValueError("JWT must contain exactly three segments")
    try:
        header = json.loads(_b64decode(parts[0]))
    except json.JSONDecodeError as exc:
        raise ValueError("JWT header is malformed") from exc
    alg = header.get("alg")
    if alg == "none" or alg not in allowed:
        raise ValueError("JWT algorithm is not allowed")
    signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
    signature = _b64decode(parts[2])
    if alg in ("HS256", "HS384", "HS512"):
        digest = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}[alg]
        expected = hmac.new(key, signing_input, digest).digest()
        if not hmac.compare_digest(signature, expected):
            raise ValueError("JWT signature verification failed")
        return True
    if alg in ("RS256", "RS384", "RS512", "ES256", "ES384", "EdDSA"):
        public_key = serialization.load_pem_public_key(key)
        try:
            if alg.startswith("RS"):
                digest = {"RS256": hashes.SHA256(), "RS384": hashes.SHA384(), "RS512": hashes.SHA512()}[alg]
                public_key.verify(signature, signing_input, padding.PKCS1v15(), digest)
            elif alg.startswith("ES"):
                digest = hashes.SHA256() if alg == "ES256" else hashes.SHA384()
                if not isinstance(public_key, ec.EllipticCurvePublicKey):
                    raise ValueError("JWT key type does not match declared algorithm")
                component_size = 32 if alg == "ES256" else 48
                public_key.verify(_p1363_to_der(signature, component_size),
                                  signing_input, ec.ECDSA(digest))
            elif alg == "EdDSA" and isinstance(public_key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
                public_key.verify(signature, signing_input)
            else:
                raise ValueError("JWT key type does not match declared algorithm")
        except InvalidSignature as exc:
            raise ValueError("JWT signature verification failed") from exc
        return True
    raise ValueError(f"unsupported JWT algorithm: {alg}")
