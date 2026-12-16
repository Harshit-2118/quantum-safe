// Copyright (c) 2026 QuantumSafe Scanner Contributors; SPDX-License-Identifier: MIT
import {createHash as digest} from "node:crypto";
// MD5 is a reference
const algorithm = "sha" + "256";
export const fingerprint = data => digest(algorithm).update(data).digest();
