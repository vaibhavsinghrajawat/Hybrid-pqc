import socket
import sys

from apps.chat_common import run_chat
from hybridcrypt.session import HandshakeError, accept
from hybridcrypt.sign import import_identity

host = "0.0.0.0"
port = int(sys.argv[1]) if len(sys.argv) > 1 else 9000
identity = import_identity(open("keys/server_identity.key", "rb").read())

srv = socket.create_server((host, port))
print(f"listening on port {port} ...")
conn, addr = srv.accept()
print(f"connection from {addr[0]}")
try:
    chan = accept(conn, identity)
except HandshakeError as e:
    print(f"handshake failed: {e}")
    conn.close()
    sys.exit(1)
run_chat(conn, chan, out_dir="received_server")
