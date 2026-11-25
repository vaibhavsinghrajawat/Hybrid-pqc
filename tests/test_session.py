import socket
import threading

from hybridcrypt.net import recv_frame, send_frame
from hybridcrypt.session import HandshakeError, accept, connect
from hybridcrypt.sign import generate_identity


def run_pair(server_priv, pinned_pub):
    c_sock, s_sock = socket.socketpair()
    c_sock.settimeout(10)
    s_sock.settimeout(10)
    result = {}

    def server():
        try:
            result["channel"] = accept(s_sock, server_priv)
        except Exception as exc:
            result["error"] = exc

    t = threading.Thread(target=server)
    t.start()
    try:
        client_result = connect(c_sock, pinned_pub)
    except Exception as exc:
        client_result = exc
    c_sock.close()
    t.join(timeout=10)
    s_sock.close()
    return client_result, result


def test_full_handshake_and_messages():
    priv, pub = generate_identity()
    client_chan, res = run_pair(priv, pub)
    assert not isinstance(client_chan, Exception), client_chan
    server_chan = res["channel"]
    assert server_chan.decrypt(client_chan.encrypt(b"hi server")) == b"hi server"
    assert client_chan.decrypt(server_chan.encrypt(b"hi client")) == b"hi client"


def test_wrong_pinned_identity_rejected():
    priv, _ = generate_identity()
    _, other_pub = generate_identity()
    client_result, _ = run_pair(priv, other_pub)
    assert isinstance(client_result, HandshakeError)


def test_frame_roundtrip():
    a, b = socket.socketpair()
    a.settimeout(10)
    b.settimeout(10)
    data = bytes(range(256)) * 400          # about 100 KB
    send_frame(a, data)
    assert recv_frame(b) == data
    a.close()
    b.close()
