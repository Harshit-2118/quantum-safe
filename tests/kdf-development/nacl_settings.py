# Source-only fixtures. Values are placeholders.
from nacl.secret import SecretBox as Secret
from nacl.public import Box, PrivateKey, PublicKey, SealedBox
from nacl.utils import random as draw
from secrets import token_bytes
import os
import random

key = b"K" * 32
box = Secret(key)
alias = box
nonce = draw(24)
box.encrypt(first, nonce)
encrypt = alias.encrypt
encrypt(second, nonce=nonce)
box.decrypt(ciphertext, nonce)
box.encrypt(message)
box.decrypt(ciphertext)
literal = b"Z" * 24
box.encrypt(first, literal)
Secret(key).encrypt(second, b"Z" * 24)
other = Secret(token_bytes(32))
other.encrypt(message, literal)
other.encrypt(message, os.urandom(24))
other.encrypt(message, os.urandom(24))
other.encrypt(message, random.randbytes(24))
private = PrivateKey(b"P" * 32)
public = PublicKey(b"Q" * 32)
pair = Box(private, public)
pair.encrypt(first, nonce)
pair.encrypt(second, nonce)
SealedBox(public).encrypt(message, encoder)
SealedBox(private).decrypt(ciphertext)
Secret(runtime_key).encrypt(message, **kwargs)
