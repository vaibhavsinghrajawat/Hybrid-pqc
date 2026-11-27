import os

from hybridcrypt.channel import Channel, DecryptionError

key_a, key_b = os.urandom(32), os.urandom(32)
sender, receiver = Channel(key_a, key_b), Channel(key_b, key_a)

# 1. normal message
rec = sender.encrypt(b"pay 100 rupees to Asha")
print("normal   :", receiver.decrypt(rec))

# 2. flip one bit of the ciphertext
rec = bytearray(sender.encrypt(b"pay 100 rupees to Asha"))
rec[3] ^= 0x01
try:
    receiver.decrypt(bytes(rec))
    print("tampered : ACCEPTED (bad!)")
except DecryptionError:
    print("tampered : rejected")

# 3. replay an old record
sender2, receiver2 = Channel(key_a, key_b), Channel(key_b, key_a)
old = sender2.encrypt(b"first")
receiver2.decrypt(old)
try:
    receiver2.decrypt(old)
    print("replayed : ACCEPTED (bad!)")
except DecryptionError:
    print("replayed : rejected")
