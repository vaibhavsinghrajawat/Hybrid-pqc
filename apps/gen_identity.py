import os

from hybridcrypt.sign import export_identity, generate_identity

os.makedirs("keys", exist_ok=True)
identity, pub = generate_identity()
with open("keys/server_identity.key", "wb") as f:
    f.write(export_identity(identity))
os.chmod("keys/server_identity.key", 0o600)
with open("keys/server_identity.pub", "wb") as f:
    f.write(pub)
print("wrote keys/server_identity.key (secret) and keys/server_identity.pub (public)")
