# hybridcrypt/channel.py
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

AAD = b"hybridcrypt v1 record"


class DecryptionError(Exception):
    """Message was tampered with, replayed, reordered, or used the wrong key."""


class Channel:
    def __init__(self, send_key, recv_key):
        self._send = AESGCM(send_key)
        self._recv = AESGCM(recv_key)
        self._send_count = 0
        self._recv_count = 0

    @staticmethod
    def _nonce(counter):
        return bytes(4) + counter.to_bytes(8, "big")     # 12 bytes total

    def encrypt(self, plaintext):
        ct = self._send.encrypt(self._nonce(self._send_count), plaintext, AAD)
        self._send_count += 1
        return ct

    def decrypt(self, ciphertext):
        try:
            pt = self._recv.decrypt(self._nonce(self._recv_count), ciphertext, AAD)
        except InvalidTag:
            raise DecryptionError("bad tag: tampered, replayed, reordered or wrong key") from None
        self._recv_count += 1
        return pt
