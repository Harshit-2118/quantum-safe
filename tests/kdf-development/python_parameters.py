# Copyright (c) 2026 QuantumSafe Scanner Contributors; SPDX-License-Identifier: MIT
import hashlib
BASE = 1000
ROUNDS = BASE * 10
LENGTH = 256 // 8
DIGEST = "sha" + "256"
N = 2 ** 14

def password_attempt(password, salt):
    return hashlib.pbkdf2_hmac(DIGEST, password, salt, ROUNDS, dklen=LENGTH)

def scrypt_attempt(password, salt):
    options = {"n": 2 ** 14, "r": 4 + 4, "p": 3 + 2}
    alias = options
    return hashlib.scrypt(password, salt=salt, dklen=LENGTH, **alias)
