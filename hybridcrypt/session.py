# hybridcrypt/session.py
import os

from .channel import Channel, DecryptionError
from .kdf import derive_session_keys
from .kem import client_encapsulate, server_decapsulate, server_generate
from .net import recv_frame, send_frame
from .sign import sign, verify

SIG_CONTEXT = b"hybridcrypt v1 server hello"
SERVER_DONE = b"server finished"
CLIENT_DONE = b"client finished"


class HandshakeError(Exception):
    pass


def _check_finished(channel, frame, expected):
    try:
        ok = channel.decrypt(frame) == expected
    except DecryptionError:
        ok = False
    if not ok:
        raise HandshakeError("key confirmation failed")


def accept(sock, identity_private):
    """Server side of the handshake. Returns a Channel."""
    nonce_c = recv_frame(sock)
    if len(nonce_c) != 32:
        raise HandshakeError("bad client nonce")

    state, public_blob = server_generate()
    signature = sign(identity_private, SIG_CONTEXT + nonce_c + public_blob)
    send_frame(sock, public_blob)
    send_frame(sock, signature)

    reply_blob = recv_frame(sock)
    try:
        secret_x, secret_kem = server_decapsulate(state, reply_blob)
    except ValueError:
        raise HandshakeError("bad client reply") from None

    k_c2s, k_s2c = derive_session_keys(secret_x, secret_kem, nonce_c + public_blob + reply_blob)
    channel = Channel(send_key=k_s2c, recv_key=k_c2s)

    send_frame(sock, channel.encrypt(SERVER_DONE))
    _check_finished(channel, recv_frame(sock), CLIENT_DONE)
    return channel


def connect(sock, server_identity_pub):
    """Client side of the handshake. Returns a Channel."""
    nonce_c = os.urandom(32)
    send_frame(sock, nonce_c)

    public_blob = recv_frame(sock)
    signature = recv_frame(sock)
    if not verify(server_identity_pub, SIG_CONTEXT + nonce_c + public_blob, signature):
        raise HandshakeError("server signature invalid")

    try:
        reply_blob, secret_x, secret_kem = client_encapsulate(public_blob)
    except ValueError:
        raise HandshakeError("bad server hello") from None
    send_frame(sock, reply_blob)

    k_c2s, k_s2c = derive_session_keys(secret_x, secret_kem, nonce_c + public_blob + reply_blob)
    channel = Channel(send_key=k_c2s, recv_key=k_s2c)

    _check_finished(channel, recv_frame(sock), SERVER_DONE)
    send_frame(sock, channel.encrypt(CLIENT_DONE))
    return channel
