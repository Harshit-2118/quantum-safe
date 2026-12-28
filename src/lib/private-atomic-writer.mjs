import * as fsPromises from 'node:fs/promises';
import { constants } from 'node:fs';
import { randomBytes } from 'node:crypto';
import path from 'node:path';

export const PRIVATE_ARTIFACT_ATTEMPTS = 8;
const tokenPattern = /^[0-9a-f]{32}$/;
const privateMode = 0o600;
const openFlags = constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0);
const allowedCodes = new Set(['EACCES','EPERM','EEXIST','ENOENT','ENOTDIR','EISDIR','ELOOP','ENOSPC','EDQUOT','EIO','EXDEV','EROFS','EMFILE','ENFILE','EBUSY','EINVAL','ENOTSUP','EOPNOTSUPP','EBADF','EINTR']);
const codeFor = error => allowedCodes.has(error?.code) ? error.code : undefined;

/** Public errors carry the primary stage and a finite errno, never raw paths or causes. */
export class PrivateArtifactError extends Error {
  constructor(stage, error, published = false) {
    const code = codeFor(error);
    super('Private artifact write refused (' + stage + (code ? ': ' + code : '') + ').' +
      (published ? ' A complete output was already published; cleanup failed.' : ''));
    this.name = 'PrivateArtifactError';
    this.stage = stage;
    this.code = code;
    this.published = published;
  }
}
const refused = (stage, error, published = false) => new PrivateArtifactError(stage,error,published);
const pathEqual = (a,b) => process.platform === 'win32' ? a.toLowerCase() === b.toLowerCase() : a === b;
const numberIdentity = value => (typeof value === 'bigint' && value >= 0n) ||
  (typeof value === 'number' && Number.isSafeInteger(value) && value >= 0);
const sameIdentity = (a,b) => a && b && numberIdentity(a.dev) && numberIdentity(a.ino) &&
  a.dev === b.dev && a.ino === b.ino && a.ino !== 0n && a.ino !== 0;
const unlinkedTemp = st => st.nlink === 1n || st.nlink === 1;
const statOptions = { bigint: true };
const numericMode = st => Number(st.mode) & 0o7777;

async function inspectParent(parent, fs) {
  const root = path.parse(parent).root;
  let current = root, st = await fs.lstat(current,statOptions);
  if (!st.isDirectory() || st.isSymbolicLink()) throw refused('parent');
  for (const part of path.relative(root,parent).split(path.sep).filter(Boolean)) {
    current = path.join(current,part);
    st = await fs.lstat(current,statOptions);
    if (!st.isDirectory() || st.isSymbolicLink()) throw refused('parent');
  }
  if (!sameIdentity(st,st) || !pathEqual(await fs.realpath(parent),parent)) throw refused('parent');
  // POSIX: the immediate destination directory must have a trusted owner and
  // no group/other write permission. Ancestors and ACLs still require trust.
  // Windows ACL confidentiality is not established by POSIX mode bits.
  if (process.platform !== 'win32') {
    if ((numericMode(st) & 0o022) !== 0 ||
        (typeof process.geteuid === 'function' && Number(st.uid) !== process.geteuid())) throw refused('parent');
  }
  return st;
}
async function inspectTarget(target, fs) {
  let st;
  try { st = await fs.lstat(target,statOptions); }
  catch (error) { if (error?.code === 'ENOENT') return null; throw error; }
  if (st.isSymbolicLink() || !st.isFile()) throw refused('destination');
  return st;
}
async function ownedPath(temp, owned, fs) {
  let current;
  try { current = await fs.lstat(temp,statOptions); }
  catch (error) { if (error?.code === 'ENOENT') return false; throw error; }
  if (!current.isFile() || current.isSymbolicLink() || !sameIdentity(current,owned)) throw refused('temporary-identity');
  return true;
}

/**
 * Write complete bytes through an exclusive same-directory temporary file.
 * Replace publishes with rename only; create-only publishes with a hard link
 * only, failing closed on unsupported filesystems. No previous-output unlink.
 * Atomic visibility is not crash durability; no fsync guarantee is made.
 *
 * The directory hierarchy, other writers and ACL administration must be
 * trusted. Portable Node APIs cannot make pathname identity checks and
 * rename/link/unlink atomic together against a hostile directory mutator.
 * Identifiable substitutions are rejected; cleanup never targets a path known
 * to be reassigned. Use an owner-controlled, private parent.
 *
 * The fs/randomToken seams exist for deterministic offline failure controls;
 * product callers use the defaults and never supply dependencies from input.
 */
// Concurrent Windows renames can fail while another replacement checks
// the same destination. Serialize only this process's Windows replacements.
// Create-only callers retain hard-link exclusion and distinct paths are independent.
const pendingReplacements = new Map();
export async function writePrivateArtifact(destination, body, options = {}) {
  if (process.platform !== 'win32' || options?.policy !== 'replace' ||
      typeof destination !== 'string' || !destination || destination.includes('\0')) {
    return publishArtifact(destination, body, options);
  }
  const target = path.resolve(destination);
  const key = target.toLowerCase();
  const previous = pendingReplacements.get(key);
  let release;
  const current = new Promise(resolve => { release = resolve; });
  pendingReplacements.set(key, current);
  try {
    if (previous) await previous;
    return await publishArtifact(target, body, options);
  } finally {
    if (pendingReplacements.get(key) === current) pendingReplacements.delete(key);
    release();
  }
}

async function publishArtifact(destination, body, {
  policy = 'create-only', fs = fsPromises, randomToken = () => randomBytes(16).toString('hex')
} = {}) {
  if (typeof destination !== 'string' || !destination || destination.includes('\0') ||
      !['create-only','replace'].includes(policy) ||
      !(typeof body === 'string' || body instanceof Uint8Array)) throw refused('arguments');
  const target = path.resolve(destination), parent = path.dirname(target);
  if (process.platform === 'win32' && (/[<>:"|?*]|[ .]$/.test(path.basename(target)) ||
      /^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)/i.test(path.basename(target)))) throw refused('destination');
  const size = typeof body === 'string' ? Buffer.byteLength(body,'utf8') : body.byteLength;
  let stage = 'parent', parentIdentity, temp, owned, handle, primary, published = false;
  const assertParent = async () => {
    const current = await inspectParent(parent,fs);
    if (!sameIdentity(current,parentIdentity)) throw refused('parent');
  };
  try {
    parentIdentity = await inspectParent(parent,fs);
    stage = 'destination';
    const original = await inspectTarget(target,fs);
    if (policy === 'create-only' && original) throw refused(stage,{code:'EEXIST'});
    // Never widen owner-read/write permissions of an existing restrictive
    // destination. New files request 0600, subject to the caller's umask.
    const requestedMode = process.platform !== 'win32' && original ? privateMode & numericMode(original) : privateMode;
    stage = 'temporary-open';
    for (let attempt = 0; attempt < PRIVATE_ARTIFACT_ATTEMPTS; attempt++) {
      const token = randomToken();
      if (typeof token !== 'string' || !tokenPattern.test(token)) throw refused('temporary-name');
      temp = path.join(parent,'.qs-private-'+token+'.tmp');
      if (pathEqual(temp,target)) continue;
      await assertParent();
      try {
        handle = await fs.open(temp,openFlags,requestedMode);
        // Ownership begins only with the successful exclusive open; the
        // descriptor identity must then be established before pathname use.
        break;
      } catch (error) {
        if (error?.code !== 'EEXIST') throw error;
      }
    }
    if (!handle) throw refused('collision-limit',{code:'EEXIST'});
    stage = 'temporary-identity';
    owned = await handle.stat(statOptions);
    if (!owned.isFile() || !sameIdentity(owned,owned) || !unlinkedTemp(owned) || !await ownedPath(temp,owned,fs)) throw refused(stage);
    stage = 'permissions';
    if (process.platform !== 'win32' && (numericMode(owned) & ~requestedMode) !== 0) throw refused(stage);
    stage = 'write';
    await handle.writeFile(body);
    const written = await handle.stat(statOptions);
    if (!sameIdentity(written,owned) || !unlinkedTemp(written) || Number(written.size) !== size) throw refused(stage);
    await assertParent();
    stage = 'destination';
    const latest = await inspectTarget(target,fs);
    if (policy === 'create-only' && latest) throw refused(stage,{code:'EEXIST'});
    if (process.platform !== 'win32') {
      stage = 'permissions';
      const actual = numericMode(written);
      const narrow = (actual & requestedMode & (latest ? numericMode(latest) : privateMode));
      if (narrow !== actual) await handle.chmod(narrow);
      const guarded = await handle.stat(statOptions);
      if (!sameIdentity(guarded,owned) || (numericMode(guarded) & ~narrow) !== 0) throw refused(stage);
    }
    stage = 'close';
    await handle.close();
    handle = undefined;
    stage = 'temporary-identity';
    await assertParent();
    if (!await ownedPath(temp,owned,fs)) throw refused(stage);
    stage = 'destination';
    const beforePublish = await inspectTarget(target,fs);
    // The prior destination may have tightened during the close interval.
    // Refuse, rather than widen, if the new inode's mode no longer fits.
    if (policy === 'create-only' && beforePublish) throw refused(stage,{code:'EEXIST'});
    const now = await fs.lstat(temp,statOptions);
    if (!sameIdentity(now,owned) || !unlinkedTemp(now) || Number(now.size) !== size) throw refused('temporary-identity');
    if (process.platform !== 'win32' &&
        ((numericMode(now) & ~requestedMode) !== 0 ||
         (beforePublish && (numericMode(now) & ~numericMode(beforePublish) & privateMode) !== 0)))
      throw refused('permissions');
    stage = 'publish';
    if (policy === 'replace') {
      await fs.rename(temp,target);
      published = true;
      // Rename consumes our temp entry. Never unlink its former pathname:
      // a new, unrelated entry could now exist there.
      owned = undefined;
    } else {
      // Atomic create-only: link creates a directory entry iff target absent.
      // Existence checks above are advisory; the syscall provides exclusion.
      await fs.link(temp,target);
      published = true;
    }
  } catch (error) {
    primary = error instanceof PrivateArtifactError ? error : refused(stage,error,published);
  } finally {
    if (handle) {
      // A failed close may leave the owned descriptor live. One best-effort
      // retry, never an unbounded cleanup loop, and preserve the primary error.
      try { await handle.close(); }
      catch (error) { primary ??= refused('close',error,published); }
    }
    if (owned && temp) {
      try {
        await assertParent();
        if (await ownedPath(temp,owned,fs)) await fs.unlink(temp);
      } catch (error) { primary ??= refused('cleanup',error,published); }
    }
  }
  if (primary) throw primary;
}
