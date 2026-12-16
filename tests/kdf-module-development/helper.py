# Copyright (c) 2026 QuantumSafe Scanner Contributors; SPDX-License-Identifier: MIT
import hashlib
def derive(password,salt,settings):
 return hashlib.scrypt(password,salt=salt,dklen=32,**settings)
