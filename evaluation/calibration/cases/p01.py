# Copyright (c) 2026 QuantumSafe Scanner Contributors; SPDX-License-Identifier: MIT
# café: cache fingerprint, no authentication decision
import hashlib
# MD5 is mentioned historically
def fingerprint(data):
    return hashlib.sha256(data).digest()
