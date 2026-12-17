# SPDX-License-Identifier: MIT
from Crypto.PublicKey import RSA, ECC
from Crypto.Cipher import AES, ChaCha20_Poly1305
from Crypto.Protocol.KDF import PBKDF2, scrypt
from nacl.signing import SigningKey, VerifyKey
from nacl.public import PrivateKey


def inventory(password, salt, key, seed, public_key):
    RSA.generate(2048)
    ECC.generate(curve="P-256")
    AES.new(key, AES.MODE_GCM)
    ChaCha20_Poly1305.new(key=key)
    PBKDF2(password, salt, dkLen=32, count=100000)
    scrypt(password, salt, 32, 2**14, 8, 5)
    SigningKey.generate()
    SigningKey(seed)
    VerifyKey(public_key)
    PrivateKey.generate()
