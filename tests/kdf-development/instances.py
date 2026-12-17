# Source-only development cases. Inputs intentionally remain unresolved.
from nacl.signing import SigningKey as Key
from nacl.public import Box, SealedBox
from nacl.secret import SecretBox
import jwt as tokens
import bcrypt
from argon2 import PasswordHasher as Hasher
from argon2.low_level import hash_secret_raw

key = Key.generate()
sign = key.sign
signed = sign(message)
key.verify_key.verify(signed)
box = Box(private, public)
box.encrypt(message)
box.decrypt(ciphertext)
SealedBox(public).encrypt(message)
secret = SecretBox(shared)
secret.encrypt(message)
secret.decrypt(ciphertext)
tokens.encode(payload, key_bytes)
tokens.decode(token, options={"verify_signature": False})
tokens.PyJWT().decode_complete(token)
salt = bcrypt.gensalt()
digest = bcrypt.hashpw(password, salt)
bcrypt.checkpw(password, digest)
hasher = Hasher()
encoded = hasher.hash(password)
hasher.verify(encoded, password)
hasher.check_needs_rehash(encoded)
hash_secret_raw(password, salt, time_cost, memory_cost, parallelism, length, variant)
