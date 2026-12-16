# Copyright (c) 2026 QuantumSafe Scanner Contributors; SPDX-License-Identifier: MIT
from config import options,make
from helper import derive
# Source-only callers; scanner tests never execute targets.
derive("fixture-password","fixture-salt",options)
derive("fixture-password","fixture-salt",make())
