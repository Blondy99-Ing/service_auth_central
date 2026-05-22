import base64
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")

def public_pem_to_jwk(public_pem: str, kid: str = "auth-key-1"):
    pub = serialization.load_pem_public_key(public_pem.encode())
    if not isinstance(pub, rsa.RSAPublicKey):
        raise ValueError("Public key must be RSA")
    numbers = pub.public_numbers()
    n = _b64u(numbers.n.to_bytes((numbers.n.bit_length() + 7) // 8, "big"))
    e = _b64u(numbers.e.to_bytes((numbers.e.bit_length() + 7) // 8, "big"))
    return {
        "kty": "RSA",
        "use": "sig",
        "alg": "RS256",
        "kid": kid,
        "n": n,
        "e": e,
    }
