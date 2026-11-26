from hybridcrypt.sign import export_identity, generate_identity, import_identity, sign, verify


def test_identity_roundtrip():
    ident, pub = generate_identity()
    restored = import_identity(export_identity(ident))
    sig = sign(restored, b"hello")
    assert verify(pub, b"hello", sig)
    assert not verify(pub, b"other", sig)
