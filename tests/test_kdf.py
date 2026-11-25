from hybridcrypt.kem import server_generate,client_encapsulate,server_decapsulate
from hybridcrypt.kdf import derive_session_keys

def handshake():
    state,pub = server_generate()
    reply, sx_c,sk_c = client_encapsulate(pub)
    sx_s,sk_s = server_decapsulate(state,reply)
    return pub,reply,(sx_c,sk_c),(sx_s,sk_s)

def test_bot_side_get_same_key():
    pub,reply,c,s = handshake()
    assert derive_session_keys(*c,pub+reply)==derive_session_keys(*s,pub+reply)
    
def test_changes_transcript_changes_keys():
    pub,reply,c,s = handshake()
    assert derive_session_keys(*c,pub+reply)!=derive_session_keys(*c,pub+reply+b"x")
    
def test_either_secret_changes_keys():
      pub,reply,c,s = handshake()
      base = derive_session_keys(*c,pub+reply)
      assert derive_session_keys(b"\x00"*32,c[1],pub+reply)!=base
      assert derive_session_keys(c[0],b"\x00"*32,pub+reply)!=base