import pytest
from hybridcrypt.kem import server_generate,client_encapsulate,server_decapsulate

def test_both_side_agree():
    state, pub = server_generate()
    reply, sx_c, sk_c = client_encapsulate(pub)
    sx_s, sk_s = server_decapsulate(state, reply)
    assert sx_c == sx_s
    assert sk_c == sk_s
    
def test_bad_length_rjected():
    state, pub = server_generate()
    with pytest.raises(ValueError):
        client_encapsulate(pub[:-1])
            