import uuid
import time
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization

class Key:
    def __init__(self, private_key, kid, expiry):
        self.private_key = private_key
        self.public_key = private_key.public_key()
        self.kid = kid
        self.expiry = expiry

keys = []

# Generate 3 keys
for _ in range(3):
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    kid = str(uuid.uuid4())
    expiry = int(time.time()) + 300  # expires in 5 minutes
    keys.append(Key(private_key, kid, expiry))
