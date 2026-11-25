import os
import pytest
from hybridcrypt.channel import Channel, DecryptionError


def pair():
    k_c2s, k_s2c = bytes(range(32)), bytes(range(32, 64))
    client = Channel(send_key=k_c2s, recv_key=k_s2c)
    server = Channel(send_key=k_s2c, recv_key=k_c2s)
    return client, server


def test_roundtrip_both_directions():
    client, server = pair()
    assert server.decrypt(client.encrypt(b"hello server")) == b"hello server"
    assert client.decrypt(server.encrypt(b"hello client")) == b"hello client"


def test_many_messages_in_order():
    client, server = pair()
    for i in range(50):
        msg = f"message {i}".encode()
        assert server.decrypt(client.encrypt(msg)) == msg


def test_same_plaintext_gives_different_ciphertext():
    client, _ = pair()
    assert client.encrypt(b"same") != client.encrypt(b"same")


def test_tampered_message_rejected():
    client, server = pair()
    ct = bytearray(client.encrypt(b"pay 100"))
    ct[0] ^= 1
    with pytest.raises(DecryptionError):
        server.decrypt(bytes(ct))


def test_replayed_message_rejected():
    client, server = pair()
    ct = client.encrypt(b"once")
    assert server.decrypt(ct) == b"once"
    with pytest.raises(DecryptionError):
        server.decrypt(ct)


def test_reordered_message_rejected():
    client, server = pair()
    client.encrypt(b"first")
    second = client.encrypt(b"second")
    with pytest.raises(DecryptionError):
        server.decrypt(second)


def test_own_message_cannot_be_read_back():
    client, _ = pair()
    with pytest.raises(DecryptionError):
        client.decrypt(client.encrypt(b"x"))


def test_large_payload():
    client, server = pair()
    data = os.urandom(1_000_000)
    assert server.decrypt(client.encrypt(data)) == data
