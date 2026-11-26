# hybridcrypt

A small Python library for a **hybrid classical + post-quantum secure channel**.

- Key exchange: X25519 + ML-KEM-768 (both secrets combined with HKDF-SHA256)
- Signatures: Ed25519 + ML-DSA-65 (both must verify)
- Data channel: AES-256-GCM with per-direction keys and counter nonces
- Framing: 4-byte length prefix over TCP
- Includes a demo chat app that can also send images

> Educational project. It has not been independently audited, so do not use it to protect real secrets.

## Requirements

The native **liboqs** C library must be installed first, then:

```bash
pip install cryptography liboqs-python
```

## Install

```bash
git clone https://github.com/<your-username>/hybrid-pqc.git
cd hybrid-pqc
pip install -e ".[dev]"
python -m pytest -q
```

## Usage

Server:

```python
import socket
from hybridcrypt.session import accept

srv = socket.create_server(("0.0.0.0", 9000))
conn, _ = srv.accept()
chan = accept(conn, identity_private)      # server identity key
```

Client:

```python
import socket
from hybridcrypt.session import connect

sock = socket.create_connection(("127.0.0.1", 9000))
chan = connect(sock, server_identity_pub)  # pinned server public key
```

Run the demo chat:

```bash
python -m apps.gen_identity
python -m apps.chat_server
python -m apps.chat_client
```

## License

MIT
