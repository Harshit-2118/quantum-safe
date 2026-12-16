# Copyright (c) 2026 QuantumSafe Scanner Contributors; SPDX-License-Identifier: MIT
import hashlib
BASE = 1000
ROUNDS = BASE * 10
LENGTH = 256 // 8
DIGEST = "sha" + "256"
N = 2 ** 14

def password_attempt(password, salt):
    return hashlib.pbkdf2_hmac(DIGEST, password, salt, ROUNDS, dklen=LENGTH)

def derive_scrypt(password, salt, settings):
    return hashlib.scrypt(password, salt=salt, **settings)

def make_scrypt_options(n, length):
    base = {"n": n, "r": 4 + 4}
    configuration = {**base, "p": 3 + 2, "dklen": length}
    return configuration

def scrypt_attempt(password, salt):
    options = make_scrypt_options(N, LENGTH)
    alias = options
    return derive_scrypt(password, salt, alias)

# Authored source-only caller; scanner tests never execute this fixture.
scrypt_attempt("fixture-password", "fixture-salt")
