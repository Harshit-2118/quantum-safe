// Copyright (c) 2026 QuantumSafe Scanner Contributors; SPDX-License-Identifier: MIT
import {scryptSync} from "node:crypto";
export function derive(password: string,salt: string,settings: {N:number,r:number,p:number}){
 return scryptSync(password,salt,32,settings);
}
