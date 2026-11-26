# hybridcrypt/sign.py
import oqs
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

ED_PUB_LEN = 32
ED_SIG_LEN = 64
SIG_NAME = "ML-DSA-65"


def generate_identity():
    """Return (identity_private, identity_public_blob).
    identity_public_blob = ed25519 public key (32 bytes) + ML-DSA public key."""
    ed_priv = Ed25519PrivateKey.generate()
    ed_pub = ed_priv.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    signer = oqs.Signature(SIG_NAME)
    mldsa_pub = signer.generate_keypair()
    return {"ed": ed_priv, "mldsa": signer}, ed_pub + mldsa_pub


def sign(identity_private, message):
    """Return sig_blob = ed25519 signature (64 bytes) + ML-DSA signature."""
    ed_sig = identity_private["ed"].sign(message)
    mldsa_sig = identity_private["mldsa"].sign(message)
    return ed_sig + mldsa_sig


def verify(identity_public_blob, message, sig_blob):
    """True only if BOTH signatures are valid."""
    if len(identity_public_blob) <= ED_PUB_LEN or len(sig_blob) <= ED_SIG_LEN:
        return False
    try:
        ed_pub = Ed25519PublicKey.from_public_bytes(identity_public_blob[:ED_PUB_LEN])
        ed_pub.verify(sig_blob[:ED_SIG_LEN], message)
    except (InvalidSignature, ValueError):
        return False
    with oqs.Signature(SIG_NAME) as verifier:
        return bool(
            verifier.verify(message, sig_blob[ED_SIG_LEN:], identity_public_blob[ED_PUB_LEN:])
        )


def export_identity(identity_private):
    from cryptography.hazmat.primitives.serialization import NoEncryption, PrivateFormat
    ed_raw = identity_private["ed"].private_bytes(
        serialization.Encoding.Raw, PrivateFormat.Raw, NoEncryption()
    )
    return ed_raw + identity_private["mldsa"].export_secret_key()


def import_identity(blob):
    ed = Ed25519PrivateKey.from_private_bytes(blob[:32])
    signer = oqs.Signature(SIG_NAME, blob[32:])
    return {"ed": ed, "mldsa": signer}
