// Copyright (c) 2026 QuantumSafe Scanner Contributors; SPDX-License-Identifier: MIT
import {generateKeyPair as callback} from "node:crypto";
import {promisify as wrap} from "node:util";
const generate = wrap(callback);
export async function sample(mode, options) {
  switch(mode) {case "create": return await generate("rsa", options);}
}
