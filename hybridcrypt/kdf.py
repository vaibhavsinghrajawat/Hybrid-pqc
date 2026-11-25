from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

LABEL = b"hybridcrypt v1 session keys"


def derive_session_keys(secret_x, secret_kem, transcript):
    """Mix both secrets into two 32-byte keys.
    transcript = public_blob + reply_blob (everything both sides saw in the handshake).
    Returns (key_client_to_server, key_server_to_client)."""
    ikm = secret_x + secret_kem
    okm = HKDF(
        algorithm=hashes.SHA256(),
        length=64,
        salt=None,
        info=LABEL + transcript,
    ).derive(ikm)
    return okm[:32], okm[32:]