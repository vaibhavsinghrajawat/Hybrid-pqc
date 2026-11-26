import oqs 
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from  cryptography.hazmat.primitives import serialization

#server: make both keys pair
server_x_priv = X25519PrivateKey.generate()
server_x_pub = server_x_priv.public_key()

server_kem = oqs.KeyEncapsulation("ML-KEM-768")
server_kem_pub = server_kem.generate_keypair()#secret that will be in inside server_kem

#client : use servers's public key
client_x_priv = X25519PrivateKey.generate()
client_x_pub = client_x_priv.public_key()
secret_x_client = client_x_priv.exchange(server_x_pub)

client_kem = oqs.KeyEncapsulation("ML-KEM-768")
kem_ciphertext, secret_kem_client = client_kem.encap_secret(server_kem_pub)
# now client send client_x_pub  and kem_cyphertext to the server

#SERVER : compute its own secrets
secret_x_server = server_x_priv.exchange(client_x_pub)
secret_kem_server = server_kem.decap_secret(kem_ciphertext)

#check both side agree
assert secret_x_client == secret_x_server
assert secret_kem_client == secret_kem_server
print("both of them matches")

#SIZES
raw = serialization.Encoding.Raw, serialization.PublicFormat.Raw
print("X25519 public key :" , len(server_x_pub.public_bytes(*raw)), "bytes")
print("ML-KEM public key :", len(server_kem_pub),"bytes")
print("ML-KEM ciphertext : ", len(kem_ciphertext),"bytes")
print("X25519 secret :", len(secret_x_server),"bytes")
print("ML-KEM secret :",len(secret_kem_server),"bytes")
                                                                                                             