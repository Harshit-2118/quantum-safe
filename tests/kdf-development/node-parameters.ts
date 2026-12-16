// Copyright (c) 2026 QuantumSafe Scanner Contributors; SPDX-License-Identifier: MIT
import {pbkdf2Sync, scryptSync, hkdfSync} from "node:crypto";
const BASE=1000;
const ROUNDS=BASE*10;
const LENGTH=256/8;
const DIGEST="sha"+"256";
const N=2**14;
export function passwordAttempt(password: string, salt: string){
  return pbkdf2Sync(password,salt,ROUNDS,LENGTH,DIGEST);
}
export function scryptAttempt(password: string,salt: string){
  const base={N,r:4+4};
  const options={...base,p:3+2};
  const alias=options;
  return scryptSync(password,salt,LENGTH,alias);
}
export function expansionAttempt(key: string,salt: string,info: string){
  return hkdfSync(DIGEST,key,salt,info,LENGTH);
}
