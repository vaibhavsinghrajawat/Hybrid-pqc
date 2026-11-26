import hashlib, os, socket, threading
import pytest
from hybridcrypt.channel import Channel
from hybridcrypt.filetransfer import IncomingFile, TransferError, send_file, T_FILE, T_DATA, T_END
from hybridcrypt.net import recv_frame


def pair():
    a, b = bytes(range(32)), bytes(range(32, 64))
    return Channel(a, b), Channel(b, a)


def receive(chan, sock, out_dir):
    cur = None
    while True:
        msg = chan.decrypt(recv_frame(sock))
        t, body = msg[:1], msg[1:]
        if t == T_FILE:
            cur = IncomingFile(body, out_dir)
        elif t == T_DATA:
            cur.add_chunk(body)
        elif t == T_END:
            return cur.finish(body)


def test_roundtrip(tmp_path):
    src = tmp_path / "pic.jpg"
    data = os.urandom(300_000)
    src.write_bytes(data)
    c, s = pair()
    a, b = socket.socketpair(); a.settimeout(10); b.settimeout(10)
    out = {}
    t = threading.Thread(target=lambda: out.update(path=receive(s, b, str(tmp_path / "in"))))
    t.start(); send_file(c, a, str(src)); t.join(10)
    assert open(out["path"], "rb").read() == data
    assert os.path.basename(out["path"]) == "pic.jpg"


def test_wrong_digest_rejected(tmp_path):
    inc = IncomingFile((5).to_bytes(8, "big") + b"x.bin", str(tmp_path))
    inc.add_chunk(b"hello")
    with pytest.raises(TransferError):
        inc.finish(hashlib.sha256(b"other").digest())
    assert not list(tmp_path.glob("*.part"))


def test_oversize_chunk_rejected(tmp_path):
    inc = IncomingFile((3).to_bytes(8, "big") + b"x.bin", str(tmp_path))
    with pytest.raises(TransferError):
        inc.add_chunk(b"toolong")


def test_path_traversal_name_is_sanitised(tmp_path):
    inc = IncomingFile((1).to_bytes(8, "big") + b"../../evil.txt", str(tmp_path / "in"))
    inc.add_chunk(b"x")
    path = inc.finish(hashlib.sha256(b"x").digest())
    assert os.path.dirname(path) == str(tmp_path / "in")
