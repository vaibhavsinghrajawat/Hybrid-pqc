# hybridcrypt/filetransfer.py
import hashlib
import os
import struct
import tempfile

from .net import send_frame

CHUNK = 64 * 1024
MAX_FILE = 64 * 1024 * 1024

T_TEXT = b"T"
T_FILE = b"F"      # header: 8-byte size + file name
T_DATA = b"D"      # one chunk of file data
T_END = b"E"       # SHA-256 digest of the whole file


class TransferError(Exception):
    pass


def send_file(chan, sock, path):
    size = os.path.getsize(path)
    if size > MAX_FILE:
        raise TransferError("file too large")
    name = os.path.basename(path).encode("utf-8")
    send_frame(sock, chan.encrypt(T_FILE + struct.pack(">Q", size) + name))
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(CHUNK)
            if not chunk:
                break
            digest.update(chunk)
            send_frame(sock, chan.encrypt(T_DATA + chunk))
    send_frame(sock, chan.encrypt(T_END + digest.digest()))


class IncomingFile:
    def __init__(self, header, out_dir):
        if len(header) < 9:
            raise TransferError("bad file header")
        (self.size,) = struct.unpack(">Q", header[:8])
        if self.size > MAX_FILE:
            raise TransferError("file too large")
        name = os.path.basename(header[8:].decode("utf-8", "replace")).strip()
        self.name = name or "received.bin"
        self.out_dir = out_dir
        os.makedirs(out_dir, exist_ok=True)
        fd, self.tmp_path = tempfile.mkstemp(dir=out_dir, suffix=".part")
        self._f = os.fdopen(fd, "wb")
        self._hash = hashlib.sha256()
        self.received = 0

    def add_chunk(self, data):
        if self.received + len(data) > self.size:
            self.abort()
            raise TransferError("more data than announced")
        self._f.write(data)
        self._hash.update(data)
        self.received += len(data)

    def finish(self, digest):
        self._f.close()
        if self.received != self.size or digest != self._hash.digest():
            os.remove(self.tmp_path)
            raise TransferError("file corrupted or incomplete")
        final = os.path.join(self.out_dir, self.name)
        base, ext = os.path.splitext(final)
        n = 1
        while os.path.exists(final):
            final = f"{base}_{n}{ext}"
            n += 1
        os.replace(self.tmp_path, final)
        return final

    def abort(self):
        try:
            self._f.close()
            os.remove(self.tmp_path)
        except OSError:
            pass
