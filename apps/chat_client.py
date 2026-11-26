import socket
import sys

from apps.chat_common import run_chat
from hybridcrypt.session import HandshakeError, connect

host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
port = int(sys.argv[2]) if len(sys.argv) > 2 else 9000
server_pub = open("keys/server_identity.pub", "rb").read()

sock = socket.create_connection((host, port))
try:
    chan = connect(sock, server_pub)
except HandshakeError as e:
    print(f"handshake failed: {e}")
    sock.close()
    sys.exit(1)
run_chat(sock, chan, out_dir="received_client")
