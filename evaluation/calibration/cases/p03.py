# Copyright (c) 2026 QuantumSafe Scanner Contributors; SPDX-License-Identifier: MIT
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
@replace_class
class Example:
    @replace_method
    def sample(self):
        return AESGCM(b"0" * 31)
