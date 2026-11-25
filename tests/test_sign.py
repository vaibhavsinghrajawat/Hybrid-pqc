from hybridcrypt.sign import generate_identity, sign, verify

MSG = b"handshake bytes"


def test_valid_signature_accepted():
    priv, pub = generate_identity()
    assert verify(pub, MSG, sign(priv, MSG))


def test_wrong_message_rejected():
    priv, pub = generate_identity()
    assert not verify(pub, b"other message", sign(priv, MSG))


def test_broken_classical_signature_rejected():
    priv, pub = generate_identity()
    sig = bytearray(sign(priv, MSG))
    sig[0] ^= 1                      # flip a bit in the Ed25519 part
    assert not verify(pub, MSG, bytes(sig))


def test_broken_pq_signature_rejected():
    priv, pub = generate_identity()
    sig = bytearray(sign(priv, MSG))
    sig[-1] ^= 1                     # flip a bit in the ML-DSA part
    assert not verify(pub, MSG, bytes(sig))


def test_other_identity_rejected():
    priv, _ = generate_identity()
    _, other_pub = generate_identity()
    assert not verify(other_pub, MSG, sign(priv, MSG))
