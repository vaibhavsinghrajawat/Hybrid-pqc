import oqs 
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from  cryptography.hazmat.primitives import serialization

X_LEN = 32
KEM_PUB_LEN =1184
KEM_CT_LEN =1088
KEM_NAME = "ML-KEM-768"

def _raw(pub_key):
    #X25519 public key -> 32 raw bytes
    return pub_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)

def server_generate():
    x_priv = X25519PrivateKey.generate()
    x_pub_bytes = _raw(x_priv.public_key())

    kem = oqs.KeyEncapsulation(KEM_NAME)
    kem_pub = kem.generate_keypair()
    
    server_state={"x_priv":x_priv, "kem": kem}
    return server_state, x_pub_bytes + kem_pub
#    """Return (server_state, public_blob).
    #public_blob = x25519 public key bytes + ML-KEM public key bytes
    
    
def client_encapsulate(public_blob):
    if len(public_blob)!= X_LEN + KEM_PUB_LEN:
        raise ValueError("bad server public blob length")
    
    server_x_pub = X25519PublicKey.from_public_bytes(public_blob[:X_LEN])
    server_kem_pub = public_blob[X_LEN:]
    
    client_x_priv= X25519PrivateKey.generate()
    secret_x = client_x_priv.exchange(server_x_pub)
    with oqs.KeyEncapsulation(KEM_NAME) as client_kem:
        ciphertext,secret_kem= client_kem.encap_secret(server_kem_pub)
        
    reply_blob = _raw(client_x_priv.public_key())+ciphertext
    return reply_blob,secret_x, secret_kem 


def server_decapsulate(server_state, reply_blob):
    if len(reply_blob) != X_LEN+KEM_CT_LEN:
        raise ValueError("bad client reply blob length")
    
    client_x_pub = X25519PublicKey.from_public_bytes(reply_blob[:X_LEN])
    ciphertext = reply_blob[X_LEN:]
    
    secret_x = server_state["x_priv"].exchange(client_x_pub)
    secret_kem = server_state["kem"].decap_secret(ciphertext)
    return secret_x, secret_kem    
        

    
    