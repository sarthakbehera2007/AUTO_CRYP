import base64
import hashlib
import hmac
import json
import pytest
from cryptoauto.modules.jwt.jwt import inspect_jwt, verify_jwt


def encode(data):
    return base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()


def test_jwt_hs256():
    secret = b"test-secret"
    header = encode({"alg": "HS256", "typ": "JWT"})
    payload = encode({"sub": "123", "exp": 4102444800})
    signing = f"{header}.{payload}".encode()
    signature = base64.urlsafe_b64encode(hmac.new(secret, signing, hashlib.sha256).digest()).rstrip(b"=").decode()
    token = f"{header}.{payload}.{signature}"
    assert inspect_jwt(token)["issuer"] is None
    assert verify_jwt(token, secret, ["HS256"])


def test_jwt_rejects_none():
    header = encode({"alg": "none"})
    payload = encode({"sub": "1"})
    token = f"{header}.{payload}."
    with pytest.raises(ValueError):
        verify_jwt(token, b"", ["HS256"])


def test_malformed_jwt_is_rejected():
    with pytest.raises(ValueError):
        inspect_jwt("not-a-jwt")


def test_wrong_signature_is_rejected():
    secret = b"test-secret"
    header = encode({"alg": "HS256"})
    payload = encode({"sub": "123"})
    signing = f"{header}.{payload}".encode()
    signature = base64.urlsafe_b64encode(hmac.new(b"wrong-secret", signing, hashlib.sha256).digest()).rstrip(b"=").decode()
    with pytest.raises(ValueError):
        verify_jwt(f"{header}.{payload}.{signature}", secret, ["HS256"])
