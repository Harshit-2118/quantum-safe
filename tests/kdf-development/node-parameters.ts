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
function deriveScrypt(password: string,salt: string,length: number,settings: {N:number,r:number,p:number}){
  return scryptSync(password,salt,length,settings);
}
function makeScryptOptions(n: number){
  const base={N:n,r:4+4};
  const options={...base,p:3+2};
  return options;
}
export function scryptAttempt(password: string,salt: string){
  const options=makeScryptOptions(N);
  const alias=options;
  return deriveScrypt(password,salt,LENGTH,alias);
}
export function expansionAttempt(key: string,salt: string,info: string){
  return hkdfSync(DIGEST,key,salt,info,LENGTH);
}

// Authored source-only caller; scanner tests never execute this fixture.
scryptAttempt("fixture-password","fixture-salt");
