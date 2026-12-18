# Analysis only. No credentials or installed crypto packages required.
import bcrypt as bc
from argon2 import PasswordHasher as Hasher
from argon2.low_level import Type, hash_secret_raw, hash_secret

cost = 4 + 4
salt = bc.gensalt(rounds=cost)
digest = bc.hashpw(password, salt)
bc.checkpw(password, digest)
bc.hashpw(password, bc.gensalt(10))
bc.hashpw(password, b"$2b$09$......................")
ph = Hasher(time_cost=1, memory_cost=8 * 1024, parallelism=1,
            hash_len=32, salt_len=16, type=Type.ID)
encode = ph.hash
encoded = encode(password)
ph.verify(encoded, password)
ph.check_needs_rehash(encoded)
ph.hash(password, salt=b"weak")
hash_secret(password, fresh, 3, 12288, 1, 32, Type.ID)
hash_secret_raw(secret, fresh, 1, 1024, 1, 32, Type.ID)
Hasher(2, 16, 4).hash(password)
Hasher().hash(password, **dynamic)
