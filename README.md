# hybridcrypt

A small Python library for a **hybrid classical + post-quantum secure channel**, with a demo chat app that sends text and images.

> Educational project. It has **not** been independently audited. Do not use it to protect real secrets.

## Why hybrid?

Quantum computers could break RSA and elliptic-curve cryptography, and encrypted traffic can be recorded today and decrypted later. Post-quantum algorithms fix that, but they are new. This library uses **both families together**, so a session stays secure if either one survives.

## What it does

| Part | Classical | Post-quantum | Combined how |
|---|---|---|---|
| Key exchange | X25519 | ML-KEM-768 | Both secrets go into HKDF-SHA256 with the handshake transcript |
| Server signature | Ed25519 | ML-DSA-65 | Both signatures must verify |
| Data channel | AES-256-GCM | n/a | One key per direction, counter nonces |

- Detects tampering, replay and reordering of messages
- Length-prefixed framing over TCP (16 MB max frame)
- Server identity is pinned on the client (no certificate authority)
- File transfer in 64 KB chunks with a SHA-256 check, `.part` temp files, filename sanitising and a 64 MiB limit

## Requirements

The native **liboqs** library must be installed first (see https://openquantumsafe.org), then:

```bash
git clone https://github.com/vaibhavsinghrajawat/Hybrid-pqc.git
cd Hybrid-pqc
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
python -m pytest -q
```

## Run the chat demo

```bash
python -m apps.gen_identity      # once: creates keys/server_identity.key and .pub
python -m apps.chat_server       # terminal 1
python -m apps.chat_client       # terminal 2
```

Type a message to send text. Use `/send path/to/image.jpg` to send a file and `/quit` to leave. Received files are saved in `received_server/` or `received_client/`.

Never commit `keys/server_identity.key`.

## Use the library

```python
import socket
from hybridcrypt.session import accept, connect
from hybridcrypt.sign import import_identity

# server
identity = import_identity(open("keys/server_identity.key", "rb").read())
srv = socket.create_server(("0.0.0.0", 9000))
conn, _ = srv.accept()
chan = accept(conn, identity)

# client
server_pub = open("keys/server_identity.pub", "rb").read()
sock = socket.create_connection(("127.0.0.1", 9000))
chan = connect(sock, server_pub)

# either side
record = chan.encrypt(b"hello")        # send with hybridcrypt.net.send_frame
plain = chan.decrypt(record)           # raises DecryptionError if altered
```

## Project layout

hybridcrypt/ kem.py kdf.py sign.py channel.py net.py session.py filetransfer.py
apps/ gen_identity.py chat_server.py chat_client.py chat_common.py tamper_demo.py
tests/ automated tests (pytest)
bench/ run_bench.py benchmark and results.json


## Tests, tamper demo and benchmark

```bash
python -m pytest -q              # unit tests
python -m apps.tamper_demo       # shows a modified and a replayed message being rejected
python -m bench.run_bench        # writes bench/results.json
```

The handshake exchanges 5,827 bytes in the hybrid configuration (246 bytes for classical only). Timings depend on your machine, so see `bench/results.json`.

## Security notes and limits

- One server and one client at a time; the client is not authenticated
- No certificate or revocation system; the server key is pinned out of band
- Message sizes and timing are visible to a network observer
- A packet capture of a chat session showed no plaintext in the traffic

## License

MIT
