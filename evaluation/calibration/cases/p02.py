# Copyright (c) 2026 QuantumSafe Scanner Contributors; SPDX-License-Identifier: MIT
from cryptography.hazmat.primitives.asymmetric import rsa
def test_key_fixture():
    return rsa.generate_private_key(65537, 1024)
