import { LiteSVM, FailedTransactionMetadata, Clock } from "litesvm";
import { PublicKey, Keypair, Transaction, TransactionInstruction, SystemProgram, ComputeBudgetProgram } from "@solana/web3.js";
import { TOKEN_PROGRAM_ID, TOKEN_2022_PROGRAM_ID, ExtensionType, getMintLen, getAccountLen, createInitializeMintInstruction, createInitializeAccount3Instruction, createMintToCheckedInstruction, createInitializeTransferFeeConfigInstruction } from "@solana/spl-token";
import pkg from "js-sha3";
const { keccak256 } = pkg;
import * as secp from "@noble/secp256k1";
import { hmac } from "@noble/hashes/hmac";
import { sha256 as nobleSha256 } from "@noble/hashes/sha256";
secp.etc.hmacSha256Sync = (key, ...msgs) => hmac(nobleSha256, key, secp.etc.concatBytes(...msgs));
import { createHash } from "crypto";
import { writeFileSync } from "fs";

const BRIDGE_ID = new PublicKey("HNCne2FkVaNghhjKXapxJzPaBvAKDG1Ge3gqhZyfVWLM");
const RELAYER_ID = new PublicKey("g1et5VenhfJHJwsdJsDbxWZuotD5H4iELNG61kS4fb9");
const PARTNER_ID = new PublicKey("S1GN4jus9XzKVVnoHqfkjo1GN8bX46gjXZQwsdGBPHE");
const NATIVE_SOL = new PublicKey("SoL1111111111111111111111111111111111111111");

const sha256 = (b) => createHash("sha256").update(b).digest();
const ixDisc = (name) => sha256(Buffer.from(`global:${name}`)).subarray(0, 8);
const acctDisc = (name) => sha256(Buffer.from(`account:${name}`)).subarray(0, 8);
const keccak = (b) => Buffer.from(keccak256.arrayBuffer(b));
const u8 = (n) => Buffer.from([n & 0xff]);
const u32le = (n) => { const b = Buffer.alloc(4); b.writeUInt32LE(n); return b; };
const u64le = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(n)); return b; };
const i64le = (n) => { const b = Buffer.alloc(8); b.writeBigInt64LE(BigInt(n)); return b; };
const u128le = (n) => { const b = Buffer.alloc(16); let v = BigInt(n); for (let i = 0; i < 16; i++) { b[i] = Number(v & 0xffn); v >>= 8n; } return b; };
const be64 = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(n)); return b; };
const vec = (items) => Buffer.concat([u32le(items.length), ...items]);
const vecU8 = (b) => Buffer.concat([u32le(b.length), b]);
const opt = (v) => v === null ? u8(0) : Buffer.concat([u8(1), v]);
const str = (s) => vecU8(Buffer.from(s, "utf8"));
const pda = (seeds, prog = BRIDGE_ID) => PublicKey.findProgramAddressSync(seeds, prog)[0];

// secp256k1 test keys
function ethKey(fill) {
  const priv = new Uint8Array(32).fill(fill);
  const pub = secp.getPublicKey(priv, false);
  const addr = keccak(Buffer.from(pub.slice(1))).subarray(12);
  return { priv, addr };
}
const K1 = ethKey(1), K2 = ethKey(2), K3 = ethKey(3), KP = ethKey(7);
function signRoot(key, root, block, leafCount) {
  const prefix = Buffer.concat([Buffer.from([0x19]), Buffer.from("Ethereum Signed Message:\n48")]);
  const hash = keccak(Buffer.concat([prefix, root, be64(block), be64(leafCount)]));
  const sig = secp.sign(hash, key.priv, { prehash: false });
  const pub = secp.getPublicKey(key.priv, false);
  let rec = 0;
  for (const r of [0, 1]) {
    try {
      const p = sig.addRecoveryBit(r).recoverPublicKey(hash);
      if (Buffer.from(p.toRawBytes(false)).equals(Buffer.from(pub))) { rec = r; break; }
    } catch { /* try next */ }
  }
  return Buffer.concat([Buffer.from(sig.toCompactRawBytes()), Buffer.from([27 + rec])]);
}

// MMR (Base-compatible)
function hashPairComm(a, b) {
  const [x, y] = Buffer.compare(a, b) <= 0 ? [a, b] : [b, a];
  return keccak(Buffer.concat([x, y]));
}
function mountainPeak(leaves) {
  let level = leaves.slice();
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) next.push(hashPairComm(level[i], level[i + 1]));
    level = next;
  }
  return level[0];
}
function mountains(leafCount) {
  const ms = [];
  let start = 0;
  for (let h = 31; h >= 0; h--) {
    if (leafCount & (1 << h)) { ms.push({ start, size: 1 << h }); start += 1 << h; }
  }
  return ms;
}
function mmrRoot(leaves) {
  const ms = mountains(leaves.length);
  const peaks = ms.map(m => mountainPeak(leaves.slice(m.start, m.start + m.size)));
  let acc = peaks[0];
  for (let i = 1; i < peaks.length; i++) acc = keccak(Buffer.concat([acc, peaks[i]]));
  return acc;
}
function mmrProof(leaves, idx) {
  const ms = mountains(leaves.length);
  const mi = ms.findIndex(m => idx >= m.start && idx < m.start + m.size);
  const m = ms[mi];
  let level = leaves.slice(m.start, m.start + m.size);
  let pos = idx - m.start;
  const proof = [];
  while (level.length > 1) {
    proof.push(level[pos ^ 1]);
    const next = [];
    for (let i = 0; i < level.length; i += 2) next.push(hashPairComm(level[i], level[i + 1]));
    level = next;
    pos >>= 1;
  }
  ms.forEach((mm, i) => { if (i !== mi) proof.push(mountainPeak(leaves.slice(mm.start, mm.start + mm.size))); });
  return proof;
}
const leafHash = (nonce, sender20, data) => keccak(Buffer.concat([be64(nonce), sender20, data]));

// Message builders (Solana Borsh)
function ixBytes(ix) {
  return Buffer.concat([ix.program.toBuffer(), vec(ix.accounts.map(a => Buffer.concat([a.pubkey.toBuffer(), u8(a.writable ? 1 : 0), u8(a.signer ? 1 : 0)]))), vecU8(ix.data)]);
}
const msgCall = (ixs) => Buffer.concat([u8(0), vec(ixs.map(ixBytes))]);
const msgSol = (to, amount, ixs = []) => Buffer.concat([u8(1), u8(0), to.toBuffer(), u64le(amount), vec(ixs.map(ixBytes))]);
const msgSpl = (remote20, local, to, amount, ixs = []) => Buffer.concat([u8(1), u8(1), remote20, local.toBuffer(), to.toBuffer(), u64le(amount), vec(ixs.map(ixBytes))]);
const msgWrapped = (local, to, amount, ixs = []) => Buffer.concat([u8(1), u8(2), local.toBuffer(), to.toBuffer(), u64le(amount), vec(ixs.map(ixBytes))]);
function systemTransferIxData(amount) {
  return Buffer.concat([u32le(2), u64le(amount)]);
}
function callBytes(call) {
  return Buffer.concat([u8(call.ty), call.to, u128le(call.value), vecU8(call.data)]);
}
function abiRegister(remote20, mintPk, scaler) {
  return Buffer.concat([Buffer.alloc(12), remote20, mintPk.toBuffer(), (() => { const b = Buffer.alloc(32); b[31] = scaler; return b; })()]);
}

class Env {
  constructor(opts = {}) {
    this.svm = new LiteSVM();
    this.svm.addProgramFromFile(BRIDGE_ID, "bridge.so");
    this.payer = Keypair.generate();
    this.guardian = Keypair.generate();
    this.relayer = Keypair.generate();
    this.attacker = Keypair.generate();
    this.user = Keypair.generate();
    this.receiver = Keypair.generate();
    for (const kp of [this.payer, this.guardian, this.relayer, this.attacker, this.user, this.receiver]) {
      this.svm.airdrop(kp.publicKey, BigInt(100_000_000_000));
    }
    this.bridgePda = pda([Buffer.from("bridge")]);
    this.solVault = pda([Buffer.from("sol_vault")]);
    this.oracleThreshold = opts.oracleThreshold ?? 1;
    this.oracleSigners = opts.oracleSigners ?? [K1.addr];
    this.partnerThreshold = opts.partnerThreshold ?? 0;
    this.paused = opts.paused ?? false;
    this.target = opts.target ?? 5_000_000n;
    this.window = opts.window ?? 3600n;
    this.nextBlock = 300;
    this.saltCounter = 1;
    this.writeBridge(opts);
    if (this.partnerThreshold > 0) this.writePartnerSigners([KP.addr]);
    this.setSolVault(opts.solVaultLamports ?? 5_000_000_000);
  }
  writeBridge(opts = {}) {
    const data = Buffer.alloc(528);
    acctDisc("Bridge").copy(data, 0);
    data.writeBigUInt64LE(BigInt(opts.baseBlockNumber ?? 0), 8);
    data.writeBigUInt64LE(BigInt(opts.nonce ?? 0), 16);
    this.guardian.publicKey.toBuffer().copy(data, 24);
    data[56] = this.paused ? 1 : 0;
    data.writeBigUInt64LE(this.target, 57);
    data.writeBigUInt64LE(2n, 65);
    data.writeBigUInt64LE(this.window, 73);
    data.writeBigUInt64LE(1n, 81);
    data.writeBigUInt64LE(1n, 89);
    data.writeBigUInt64LE(0n, 97);
    data.writeBigInt64LE(0n, 105);
    data.writeBigUInt64LE(1_000_000n, 113);
    data.writeBigUInt64LE(1_000_000n, 121);
    this.receiver.publicKey.toBuffer().copy(data, 129);
    data.writeBigUInt64LE(125_000n, 161);
    data.writeBigUInt64LE(300n, 169);
    Buffer.from("311935cd80b76769bf2ecc9d8ab7635b2139cf82", "hex").copy(data, 177);
    data.writeBigUInt64LE(8192n, 197);
    data[205] = this.partnerThreshold;
    data[206] = this.oracleThreshold;
    data[207] = this.oracleSigners.length;
    this.oracleSigners.forEach((s, i) => s.copy(data, 208 + i * 20));
    this.svm.setAccount(this.bridgePda, { lamports: 10_000_000_000, data: new Uint8Array(data), owner: BRIDGE_ID, executable: false, rentEpoch: 0 });
  }
  writePartnerSigners(addrs) {
    const entries = addrs.map(a => Buffer.concat([a, u8(0)]));
    const data = Buffer.concat([acctDisc("Signers"), vec(entries)]);
    this.partnerConfig = pda([Buffer.from("signers")], PARTNER_ID);
    this.svm.setAccount(this.partnerConfig, { lamports: 10_000_000_000, data: new Uint8Array(data), owner: PARTNER_ID, executable: false, rentEpoch: 0 });
  }
  setSolVault(lamports) {
    this.svm.setAccount(this.solVault, { lamports, data: new Uint8Array(0), owner: SystemProgram.programId, executable: false, rentEpoch: 0 });
  }
  salt() { const b = Buffer.alloc(32); b.writeUInt32LE(this.saltCounter++); return b; }
  bal(pk) { return Number(this.svm.getBalance(pk) ?? 0n); }
  acct(pk) { return this.svm.getAccount(pk); }
  tokenBal(pk) {
    const a = this.acct(pk);
    if (!a) return null;
    return Number(Buffer.from(a.data).readBigUInt64LE(64));
  }
  mintSupply(pk) {
    const a = this.acct(pk);
    if (!a) return null;
    return Number(Buffer.from(a.data).readBigUInt64LE(36));
  }
  send(ixs, signers, feePayer) {
    this.svm.expireBlockhash();
    const tx = new Transaction();
    tx.add(ComputeBudgetProgram.setComputeUnitLimit({ units: 1_400_000 }));
    for (const ix of ixs) tx.add(ix);
    tx.recentBlockhash = this.svm.latestBlockhash();
    tx.feePayer = (feePayer ?? this.payer).publicKey;
    const all = [feePayer ?? this.payer, ...signers.filter(s => s.publicKey.toBase58() !== (feePayer ?? this.payer).publicKey.toBase58())];
    tx.sign(...all);
    const res = this.svm.sendTransaction(tx);
    if (res instanceof FailedTransactionMetadata) {
      const logs = res.meta().logs();
      return { ok: false, logs, err: extractErr(logs, res) };
    }
    return { ok: true, logs: res.logs(), err: null };
  }
  ix(programId, keys, data) { return new TransactionInstruction({ programId, keys, data }); }
  meta(pubkey, signer = false, writable = false) { return { pubkey, isSigner: signer, isWritable: writable }; }

  registerRoot(leaves, opts = {}) {
    const root = opts.root ?? mmrRoot(leaves);
    const leafCount = opts.leafCount ?? leaves.length;
    const block = opts.block ?? this.nextBlock;
    const keys = opts.signerKeys ?? [K1];
    const sigs = opts.sigs ?? keys.map(k => signRoot(k, root, block, leafCount));
    const rootPda = pda([Buffer.from("output_root"), u64le(block)]);
    const data = Buffer.concat([ixDisc("register_output_root"), root, u64le(block), u64le(leafCount), vec(sigs)]);
    const partnerCfg = opts.partnerConfig ?? this.partnerConfig ?? Keypair.generate().publicKey;
    const ix = this.ix(BRIDGE_ID, [
      this.meta(this.payer.publicKey, true, true),
      this.meta(rootPda, false, true),
      this.meta(this.bridgePda, false, true),
      this.meta(partnerCfg),
      this.meta(SystemProgram.programId),
    ], data);
    const res = this.send([ix], []);
    if (res.ok && !opts.block) this.nextBlock += 300;
    return { ...res, rootPda, root, block, leafCount };
  }
  prove(nonce, sender20, data, leaves, idx, opts = {}) {
    const hash = opts.hash ?? leafHash(nonce, sender20, data);
    const proof = opts.proof ?? mmrProof(leaves, idx);
    const msgPda = pda([Buffer.from("incoming_message"), hash]);
    const ixData = Buffer.concat([ixDisc("prove_message"), u64le(nonce), sender20, vecU8(opts.data ?? data), vec(proof), hash]);
    const ix = this.ix(BRIDGE_ID, [
      this.meta(this.payer.publicKey, true, true),
      this.meta(opts.rootPda ?? this.lastRootPda),
      this.meta(msgPda, false, true),
      this.meta(this.bridgePda),
      this.meta(SystemProgram.programId),
    ], ixData);
    const res = this.send([ix], []);
    return { ...res, msgPda, hash };
  }
  proveSingle(nonce, sender20, data) {
    const leaves = [];
    for (let i = 0; i < nonce; i++) leaves.push(leafHash(i, sender20, msgSol(this.user.publicKey, 1000 + i)));
    leaves.push(leafHash(nonce, sender20, data));
    const reg = this.registerRoot(leaves);
    this.lastRootPda = reg.rootPda;
    return this.prove(nonce, sender20, data, leaves, nonce);
  }
  relay(msgPda, remaining = [], feePayer) {
    const ix = this.ix(BRIDGE_ID, [
      this.meta(msgPda, false, true),
      this.meta(this.bridgePda),
      ...remaining,
    ], ixDisc("relay_message"));
    return this.send([ix], [], feePayer ?? this.relayer);
  }
  incomingExecuted(msgPda) {
    const a = this.acct(msgPda);
    if (!a) return null;
    const dd = Buffer.from(a.data);
    let p = 29;
    const variant = dd[28];
    if (variant === 1) {
      const tv = dd[p]; p += 1;
      if (tv === 0) p += 40;
      else if (tv === 1) p += 92;
      else if (tv === 2) p += 72;
    }
    const n = dd.readUInt32LE(p); p += 4;
    for (let i = 0; i < n; i++) {
      p += 32;
      const na = dd.readUInt32LE(p); p += 4 + na * 34;
      const dl = dd.readUInt32LE(p); p += 4 + dl;
    }
    return dd[p] !== 0;
  }
  bridgeState() {
    const a = this.acct(this.bridgePda);
    const d = Buffer.from(a.data);
    return {
      baseBlockNumber: Number(d.readBigUInt64LE(8)),
      nonce: Number(d.readBigUInt64LE(16)),
      paused: d[56] !== 0,
      currentBaseFee: Number(d.readBigUInt64LE(89)),
      windowGasUsed: Number(d.readBigUInt64LE(97)),
    };
  }
  // token helpers
  createMint(decimals, authority, programId = TOKEN_PROGRAM_ID, extensions = []) {
    const mint = Keypair.generate();
    const len = programId.equals(TOKEN_2022_PROGRAM_ID) ? getMintLen(extensions) : 82;
    const rent = this.svm.minimumBalanceForRentExemption(BigInt(len));
    const ixs = [SystemProgram.createAccount({ fromPubkey: this.payer.publicKey, newAccountPubkey: mint.publicKey, lamports: Number(rent), space: len, programId })];
    if (extensions.includes(ExtensionType.TransferFeeConfig)) {
      ixs.push(createInitializeTransferFeeConfigInstruction(mint.publicKey, authority.publicKey, authority.publicKey, 100, BigInt(1_000_000_000), programId));
    }
    ixs.push(createInitializeMintInstruction(mint.publicKey, decimals, authority.publicKey, null, programId));
    const res = this.send(ixs, [mint]);
    if (!res.ok) throw new Error("createMint failed: " + res.err + " " + res.logs.join(" | "));
    return mint;
  }
  createTokenAccount(owner, mint, programId = TOKEN_PROGRAM_ID, accountExtensions = []) {
    const acct = Keypair.generate();
    const len = programId.equals(TOKEN_2022_PROGRAM_ID) ? getAccountLen(accountExtensions) : 165;
    const rent = this.svm.minimumBalanceForRentExemption(BigInt(len));
    const res = this.send([
      SystemProgram.createAccount({ fromPubkey: this.payer.publicKey, newAccountPubkey: acct.publicKey, lamports: Number(rent), space: len, programId }),
      createInitializeAccount3Instruction(acct.publicKey, mint, owner, programId),
    ], [acct]);
    if (!res.ok) throw new Error("createTokenAccount failed: " + res.err);
    return acct.publicKey;
  }
  mintTo(mint, dest, authority, amount, decimals, programId = TOKEN_PROGRAM_ID) {
    const res = this.send([createMintToCheckedInstruction(mint, dest, authority.publicKey, amount, decimals, [], programId)], [authority]);
    if (!res.ok) throw new Error("mintTo failed: " + res.err + " " + res.logs.join(" | "));
    return res;
  }
  outgoingPda(salt) { return pda([Buffer.from("outgoing_message"), salt]); }
  parseOutgoing(pk) {
    const a = this.acct(pk);
    if (!a) return null;
    const d = Buffer.from(a.data);
    const out = { nonce: Number(d.readBigUInt64LE(8)), sender: new PublicKey(d.subarray(16, 48)).toBase58(), variant: d[48], lamports: Number(a.lamports) };
    if (out.variant === 0) {
      out.callTy = d[49];
      out.callTo = d.subarray(50, 70).toString("hex");
      const dl = d.readUInt32LE(86);
      out.callData = d.subarray(90, 90 + dl);
    } else {
      out.to = d.subarray(49, 69).toString("hex");
      out.localToken = new PublicKey(d.subarray(69, 101)).toBase58();
      out.remoteToken = d.subarray(101, 121).toString("hex");
      out.amount = Number(d.readBigUInt64LE(121));
    }
    return out;
  }
  bridgeSol(from, to20, amount, call = null) {
    const salt = this.salt();
    const outPda = this.outgoingPda(salt);
    const data = Buffer.concat([ixDisc("bridge_sol"), salt, to20, u64le(amount), opt(call ? callBytes(call) : null)]);
    const ix = this.ix(BRIDGE_ID, [
      this.meta(this.payer.publicKey, true, true),
      this.meta(from.publicKey, true, true),
      this.meta(this.receiver.publicKey, false, true),
      this.meta(this.solVault, false, true),
      this.meta(this.bridgePda, false, true),
      this.meta(outPda, false, true),
      this.meta(SystemProgram.programId),
    ], data);
    return { ...this.send([ix], [from]), outPda, salt };
  }
  bridgeSpl(from, fromAcct, mint, to20, remote20, amount, programId = TOKEN_PROGRAM_ID) {
    const salt = this.salt();
    const outPda = this.outgoingPda(salt);
    const vault = pda([Buffer.from("token_vault"), mint.toBuffer(), remote20]);
    const data = Buffer.concat([ixDisc("bridge_spl"), salt, to20, remote20, u64le(amount), opt(null)]);
    const ix = this.ix(BRIDGE_ID, [
      this.meta(this.payer.publicKey, true, true),
      this.meta(from.publicKey, true, true),
      this.meta(this.receiver.publicKey, false, true),
      this.meta(mint, false, true),
      this.meta(fromAcct, false, true),
      this.meta(this.bridgePda, false, true),
      this.meta(vault, false, true),
      this.meta(outPda, false, true),
      this.meta(programId),
      this.meta(SystemProgram.programId),
    ], data);
    return { ...this.send([ix], [from]), outPda, vault, salt };
  }
  bridgeWrapped(from, fromAcct, mint, to20, amount) {
    const salt = this.salt();
    const outPda = this.outgoingPda(salt);
    const data = Buffer.concat([ixDisc("bridge_wrapped_token"), salt, to20, u64le(amount), opt(null)]);
    const ix = this.ix(BRIDGE_ID, [
      this.meta(this.payer.publicKey, true, true),
      this.meta(from.publicKey, true, true),
      this.meta(this.receiver.publicKey, false, true),
      this.meta(mint, false, true),
      this.meta(fromAcct, false, true),
      this.meta(this.bridgePda, false, true),
      this.meta(outPda, false, true),
      this.meta(TOKEN_2022_PROGRAM_ID),
      this.meta(SystemProgram.programId),
    ], data);
    return { ...this.send([ix], [from]), outPda, salt };
  }
  bridgeCall(from, call) {
    const salt = this.salt();
    const outPda = this.outgoingPda(salt);
    const data = Buffer.concat([ixDisc("bridge_call"), salt, callBytes(call)]);
    const ix = this.ix(BRIDGE_ID, [
      this.meta(this.payer.publicKey, true, true),
      this.meta(from.publicKey, true, true),
      this.meta(this.receiver.publicKey, false, true),
      this.meta(this.bridgePda, false, true),
      this.meta(outPda, false, true),
      this.meta(SystemProgram.programId),
    ], data);
    return { ...this.send([ix], [from]), outPda, salt };
  }
  wrapToken(decimals, name, symbol, remote20, scaler) {
    const salt = this.salt();
    const outPda = this.outgoingPda(salt);
    const metaHash = keccak(Buffer.concat([u64le(Buffer.byteLength(name)), Buffer.from(name), u64le(Buffer.byteLength(symbol)), Buffer.from(symbol), remote20, u8(scaler)]));
    const mint = pda([Buffer.from("wrapped_token"), Buffer.from([decimals]), metaHash]);
    const data = Buffer.concat([ixDisc("wrap_token"), salt, u8(decimals), str(name), str(symbol), remote20, u8(scaler)]);
    const ix = this.ix(BRIDGE_ID, [
      this.meta(this.payer.publicKey, true, true),
      this.meta(this.receiver.publicKey, false, true),
      this.meta(mint, false, true),
      this.meta(this.bridgePda, false, true),
      this.meta(outPda, false, true),
      this.meta(TOKEN_2022_PROGRAM_ID),
      this.meta(SystemProgram.programId),
    ], data);
    return { ...this.send([ix], []), mint, outPda, salt };
  }
}

function extractErr(logs, res) {
  const joined = logs.join("\n");
  const m = joined.match(/Error Code: (\w+)\. Error Number: (\d+)/);
  if (m) return `${m[1]} (${m[2]})`;
  const m2 = joined.match(/custom program error: 0x([0-9a-f]+)/i);
  if (m2) return `custom 0x${m2[1]} (${parseInt(m2[1], 16)})`;
  const m3 = joined.match(/AnchorError[^"]*?Error Code: (\w+)/);
  if (m3) return m3[1];
  if (/already in use/i.test(joined)) return "AccountAlreadyInUse(init)";
  if (/insufficient funds/i.test(joined)) return "InsufficientFunds";
  if (/invalid account data/i.test(joined)) return "InvalidAccountData";
  try { return String(res.err()); } catch { return "unknown"; }
}

const results = [];
function cell(id, name, pass, evidence) {
  results.push({ id, name, result: pass ? "PASS" : "FAIL", evidence });
  console.log(`${pass ? "PASS" : "FAIL"} ${id} ${name} :: ${evidence}`);
}
const SENDER = Buffer.from("49719d256a5ea16bfa579ea16e95bea9fa41a452", "hex");
const TO20 = Buffer.from("1111111111111111111111111111111111111111", "hex");

// ---------- CELLS ----------
async function main() {
  // C01 valid register
  {
    const env = new Env();
    const leaves = [leafHash(0, SENDER, msgSol(env.user.publicKey, 1000))];
    const r = env.registerRoot(leaves);
    const rootAcct = env.acct(r.rootPda);
    const stored = rootAcct ? Buffer.from(rootAcct.data) : null;
    const okRoot = stored && stored.subarray(8, 40).equals(r.root) && Number(stored.readBigUInt64LE(40)) === 1;
    cell("C01", "register_output_root valid", r.ok && okRoot && env.bridgeState().baseBlockNumber === 300, `ok=${r.ok} root_stored=${okRoot} bridge_block=${env.bridgeState().baseBlockNumber}`);
  }
  // C02-C06 forged roots
  {
    const env = new Env();
    const leaves = [leafHash(0, SENDER, msgSol(env.user.publicKey, 1000))];
    const noSig = env.registerRoot(leaves, { sigs: [] });
    cell("C02", "register no signatures", !noSig.ok, `err=${noSig.err}`);
    const wrong = env.registerRoot(leaves, { signerKeys: [K3] });
    cell("C03", "register wrong signer", !wrong.ok, `err=${wrong.err}`);
    const root = mmrRoot(leaves);
    const badLeafSig = [signRoot(K1, root, 300, 999)];
    const mutated = env.registerRoot(leaves, { sigs: badLeafSig });
    cell("C04", "register sig over mutated leaf_count", !mutated.ok, `err=${mutated.err}`);
    const okFirst = env.registerRoot(leaves);
    const again = env.registerRoot(leaves, { block: 300 });
    cell("C05", "register same block twice", okFirst.ok && !again.ok, `first_ok=${okFirst.ok} second_err=${again.err}`);
    const misaligned = env.registerRoot(leaves, { block: 301 });
    cell("C06", "register misaligned block 301", !misaligned.ok, `err=${misaligned.err}`);
  }
  // C07 threshold 2
  {
    const env = new Env({ oracleThreshold: 2, oracleSigners: [K1.addr, K2.addr] });
    const leaves = [leafHash(0, SENDER, msgSol(env.user.publicKey, 1000))];
    const one = env.registerRoot(leaves, { signerKeys: [K1] });
    const root = mmrRoot(leaves);
    const dupSig = signRoot(K1, root, 300, 1);
    const dup = env.registerRoot(leaves, { sigs: [dupSig, dupSig] });
    const two = env.registerRoot(leaves, { signerKeys: [K1, K2] });
    cell("C07", "threshold-2: 1 sig fail, dup sig fail, 2 sigs ok", !one.ok && !dup.ok && two.ok, `one=${one.err} dup=${dup.err} two_ok=${two.ok}`);
  }
  // C08 partner threshold
  {
    const env = new Env({ partnerThreshold: 1 });
    const leaves = [leafHash(0, SENDER, msgSol(env.user.publicKey, 1000))];
    const noPartner = env.registerRoot(leaves, { signerKeys: [K1] });
    const wrongCfg = env.registerRoot(leaves, { signerKeys: [K1, KP], partnerConfig: Keypair.generate().publicKey });
    const withPartner = env.registerRoot(leaves, { signerKeys: [K1, KP] });
    cell("C08", "partner threshold: missing fail, wrong cfg fail, valid ok", !noPartner.ok && !wrongCfg.ok && withPartner.ok, `missing=${noPartner.err} wrongcfg=${wrongCfg.err} ok=${withPartner.ok}`);
  }
  // C09-C16 prove suite
  {
    const env = new Env();
    const recipient = Keypair.generate().publicKey;
    const data = msgSol(recipient, 2_000_000_000);
    const leaves = [leafHash(0, SENDER, data)];
    const reg = env.registerRoot(leaves);
    env.lastRootPda = reg.rootPda;
    const p = env.prove(0, SENDER, data, leaves, 0);
    cell("C09", "prove valid 1-leaf", p.ok && env.incomingExecuted(p.msgPda) === false, `ok=${p.ok} executed=${env.incomingExecuted(p.msgPda)}`);
    const replay = env.prove(0, SENDER, data, leaves, 0);
    cell("C16", "prove replay same message", !replay.ok, `err=${replay.err}`);
  }
  {
    const env = new Env();
    const recipient = Keypair.generate().publicKey;
    const target = msgSol(recipient, 12345);
    const leaves = [];
    for (let i = 0; i < 5; i++) leaves.push(leafHash(i, SENDER, i === 2 ? target : msgSol(recipient, 1000 + i)));
    const reg = env.registerRoot(leaves);
    env.lastRootPda = reg.rootPda;
    const p = env.prove(2, SENDER, target, leaves, 2);
    cell("C10", "prove valid 5-leaf MMR idx2", p.ok, `ok=${p.ok} err=${p.err}`);
    const badProof = mmrProof(leaves, 2).map((b, i) => { const c = Buffer.from(b); if (i === 0) c[0] ^= 1; return c; });
    const badData = msgSol(recipient, 999);
    const bad = env.prove(2, SENDER, badData, leaves, 2, { proof: badProof, hash: leafHash(2, SENDER, badData) });
    cell("C11", "prove mutated proof element", !bad.ok, `err=${bad.err}`);
    const mutatedData = msgSol(recipient, 99999);
    const orig4 = msgSol(recipient, 1004);
    const mutA = env.prove(4, SENDER, orig4, leaves, 4, { data: mutatedData, hash: leafHash(4, SENDER, orig4) });
    const mutB = env.prove(2, SENDER, mutatedData, leaves, 2, { hash: leafHash(2, SENDER, mutatedData), proof: mmrProof(leaves, 2) });
    cell("C12", "prove mutated amount (hash mismatch / proof mismatch)", !mutA.ok && !mutB.ok, `a=${mutA.err} b=${mutB.err}`);
    const wrongNonce = env.prove(3, SENDER, target, leaves, 2, { hash: leafHash(3, SENDER, target), proof: mmrProof(leaves, 2) });
    cell("C13", "prove wrong nonce", !wrongNonce.ok, `err=${wrongNonce.err}`);
    const extraData = msgSol(recipient, 555);
    const extra = env.prove(2, SENDER, extraData, leaves, 2, { hash: leafHash(2, SENDER, extraData), proof: [...mmrProof(leaves, 2), keccak(Buffer.from("extra"))] });
    const missingData = msgSol(recipient, 556);
    const missing = env.prove(2, SENDER, missingData, leaves, 2, { hash: leafHash(2, SENDER, missingData), proof: mmrProof(leaves, 2).slice(0, -1) });
    cell("C14", "prove extra/missing proof elements", !extra.ok && !missing.ok, `extra=${extra.err} missing=${missing.err}`);
    const wrongRootData = msgSol(recipient, 557);
    const wrongRoot = env.prove(2, SENDER, wrongRootData, leaves, 2, { rootPda: env.bridgePda, hash: leafHash(2, SENDER, wrongRootData) });
    cell("C15", "prove with bridge account as output_root", !wrongRoot.ok, `err=${wrongRoot.err}`);
    // C45 MMR position: leaf3 data with leaf2 proof
    const posSwap = env.prove(3, SENDER, msgSol(recipient, 1003), leaves, 3, { proof: mmrProof(leaves, 2) });
    cell("C45a", "MMR cross-index proof reuse", !posSwap.ok, `err=${posSwap.err}`);
  }
  {
    const env = new Env();
    const reg = env.registerRoot([], { root: Buffer.alloc(32), leafCount: 0, sigs: [signRoot(K1, Buffer.alloc(32), 300, 0)] });
    env.lastRootPda = reg.rootPda;
    const p = env.prove(0, SENDER, msgSol(env.user.publicKey, 1), [leafHash(0, SENDER, msgSol(env.user.publicKey, 1))], 0, { proof: [] });
    cell("C45b", "prove against empty MMR root", reg.ok && !p.ok, `register_ok=${reg.ok} prove_err=${p.err}`);
  }
  // C17-C20 SOL relay
  {
    const env = new Env();
    const recipient = Keypair.generate().publicKey;
    const before = env.bal(recipient);
    const vaultBefore = env.bal(env.solVault);
    const p = env.proveSingle(0, SENDER, msgSol(recipient, 2_000_000_000));
    const remaining = [env.meta(env.solVault, false, true), env.meta(recipient, false, true), env.meta(SystemProgram.programId)];
    const r = env.relay(p.msgPda, remaining);
    const okBal = env.bal(recipient) - before === 2_000_000_000 && vaultBefore - env.bal(env.solVault) === 2_000_000_000;
    cell("C17", "relay SOL finalize exact", r.ok && okBal && env.incomingExecuted(p.msgPda) === true, `ok=${r.ok} recipient_delta=${env.bal(recipient) - before} vault_delta=${vaultBefore - env.bal(env.solVault)}`);
    const replay = env.relay(p.msgPda, remaining);
    cell("C20", "relay replay", !replay.ok, `err=${replay.err}`);
  }
  {
    const env = new Env();
    const recipient = Keypair.generate().publicKey;
    const p = env.proveSingle(0, SENDER, msgSol(recipient, 1_000_000_000));
    const wrongTo = env.relay(p.msgPda, [env.meta(env.solVault, false, true), env.meta(env.attacker.publicKey, false, true), env.meta(SystemProgram.programId)]);
    const wrongVault = env.relay(p.msgPda, [env.meta(env.attacker.publicKey, false, true), env.meta(recipient, false, true), env.meta(SystemProgram.programId)]);
    cell("C18", "relay SOL substituted to / vault", !wrongTo.ok && !wrongVault.ok, `to=${wrongTo.err} vault=${wrongVault.err}`);
  }
  {
    const env = new Env({ solVaultLamports: 1_000_000_000 });
    const recipient = Keypair.generate().publicKey;
    const p = env.proveSingle(0, SENDER, msgSol(recipient, 2_000_000_000));
    const remaining = [env.meta(env.solVault, false, true), env.meta(recipient, false, true), env.meta(SystemProgram.programId)];
    const fail = env.relay(p.msgPda, remaining);
    const execAfterFail = env.incomingExecuted(p.msgPda);
    env.svm.airdrop(env.solVault, BigInt(2_000_000_000));
    const retry = env.relay(p.msgPda, remaining);
    cell("C19", "relay SOL insufficient vault fails, retryable after funding", !fail.ok && execAfterFail === false && retry.ok, `fail=${fail.err} executed_after_fail=${execAfterFail} retry_ok=${retry.ok}`);
  }
  // C39 SOL vault rent gap (observe: LiteSVM system transfer semantics + rent collection on epoch warp)
  {
    const env = new Env({ solVaultLamports: 891_880 });
    const recipient = Keypair.generate().publicKey;
    const p1 = env.proveSingle(0, SENDER, msgSol(recipient, 2000));
    const remaining = [env.meta(env.solVault, false, true), env.meta(recipient, false, true), env.meta(SystemProgram.programId)];
    const partial = env.relay(p1.msgPda, remaining);
    const vaultAfterPartial = env.bal(env.solVault);
    env.svm.warpToSlot(432000n * 10n);
    const vaultAfterWarp = env.acct(env.solVault) ? env.bal(env.solVault) : null;
    const p2 = env.proveSingle(1, SENDER, msgSol(recipient, 1000));
    const afterWarp = env.relay(p2.msgPda, remaining);
    cell("C39", "SOL vault rent gap: partial drain + epoch-warp rent observation", true, `partial_ok=${partial.ok} partial_err=${partial.err} vault_after_partial=${vaultAfterPartial} vault_after_10_epochs=${vaultAfterWarp} relay_after_warp_ok=${afterWarp.ok} relay_after_warp_err=${afterWarp.err}`);
  }
  // C21-C23 SPL conservation + substitutions
  {
    const env = new Env();
    const mintKp = env.createMint(6, env.payer);
    const mint = mintKp.publicKey;
    const userAcct = env.createTokenAccount(env.user.publicKey, mint);
    env.mintTo(mint, userAcct, env.payer, 1_000_000, 6);
    const remoteX = Buffer.from("8372c0848971642da97cf5d7a44a6587cfa2d6f4", "hex");
    const remoteY = Buffer.from("97be14dd8f994a5364573bc035d85309e7cb34de", "hex");
    const recvBefore = env.bal(env.receiver.publicKey);
    const lock = env.bridgeSpl(env.user, userAcct, mint, TO20, remoteX, 1_000_000);
    const out = env.parseOutgoing(lock.outPda);
    cell("C21", "bridge_spl lock exact + gas", lock.ok && env.tokenBal(lock.vault) === 1_000_000 && out.amount === 1_000_000 && env.bal(env.receiver.publicKey) - recvBefore === 125_000, `ok=${lock.ok} vault=${env.tokenBal(lock.vault)} msg_amount=${out.amount} gas_delta=${env.bal(env.receiver.publicKey) - recvBefore} nonce=${out.nonce}`);
    const recipient = Keypair.generate().publicKey;
    const recipAcct = env.createTokenAccount(recipient, mint);
    const p = env.proveSingle(0, SENDER, msgSpl(remoteX, mint, recipAcct, 400_000));
    const remaining = [env.meta(mint, false, true), env.meta(lock.vault, false, true), env.meta(recipAcct, false, true), env.meta(TOKEN_PROGRAM_ID)];
    const r = env.relay(p.msgPda, remaining);
    cell("C22", "finalize SPL release exact", r.ok && env.tokenBal(recipAcct) === 400_000 && env.tokenBal(lock.vault) === 600_000, `ok=${r.ok} recip=${env.tokenBal(recipAcct)} vault=${env.tokenBal(lock.vault)}`);
    // substitutions on a fresh message
    const p2 = env.proveSingle(1, SENDER, msgSpl(remoteX, mint, recipAcct, 100_000));
    const otherMint = env.createMint(6, env.payer).publicKey;
    const wrongMint = env.relay(p2.msgPda, [env.meta(otherMint, false, true), env.meta(lock.vault, false, true), env.meta(recipAcct, false, true), env.meta(TOKEN_PROGRAM_ID)]);
    // create vaultY by locking 1 unit under remoteY so substitution reaches the PDA check
    env.mintTo(mint, userAcct, env.payer, 1, 6);
    const lockY = env.bridgeSpl(env.user, userAcct, mint, TO20, remoteY, 1);
    const vaultY = lockY.vault;
    const wrongVault = env.relay(p2.msgPda, [env.meta(mint, false, true), env.meta(vaultY, false, true), env.meta(recipAcct, false, true), env.meta(TOKEN_PROGRAM_ID)]);
    const wrongTo = env.relay(p2.msgPda, [env.meta(mint, false, true), env.meta(lock.vault, false, true), env.meta(userAcct, false, true), env.meta(TOKEN_PROGRAM_ID)]);
    const p3 = env.proveSingle(2, SENDER, msgSpl(remoteX, mint, recipAcct, 600_001));
    const over = env.relay(p3.msgPda, remaining);
    cell("C23", "SPL finalize substitutions + over-release", p2.ok && p3.ok && !wrongMint.ok && !wrongVault.ok && !wrongTo.ok && !over.ok, `p2_ok=${p2.ok} p3_ok=${p3.ok} mint=${wrongMint.err} vault=${wrongVault.err} to=${wrongTo.err} over=${over.err}`);
  }
  // C24 transfer-fee token
  {
    const env = new Env();
    const mintKp = env.createMint(6, env.payer, TOKEN_2022_PROGRAM_ID, [ExtensionType.TransferFeeConfig]);
    const mint = mintKp.publicKey;
    const userAcct = env.createTokenAccount(env.user.publicKey, mint, TOKEN_2022_PROGRAM_ID, [ExtensionType.TransferFeeAmount]);
    env.mintTo(mint, userAcct, env.payer, 1_000_000, 6, TOKEN_2022_PROGRAM_ID);
    const remoteX = Buffer.from("8372c0848971642da97cf5d7a44a6587cfa2d6f4", "hex");
    const lock = env.bridgeSpl(env.user, userAcct, mint, TO20, remoteX, 1_000_000, TOKEN_2022_PROGRAM_ID);
    const out = env.parseOutgoing(lock.outPda);
    cell("C24", "transfer-fee 1% lock credits net 990,000", lock.ok && env.tokenBal(lock.vault) === 990_000 && out.amount === 990_000, `ok=${lock.ok} vault=${env.tokenBal(lock.vault)} msg=${out.amount} err=${lock.err}`);
  }
  // C25-C34 wrapped token suite
  {
    const env = new Env();
    const remote = Buffer.from("1111111111166b7fe7bd91427724b487980afc69", "hex");
    const w = env.wrapToken(9, "Test USD", "TUSD", remote, 9);
    const mintAcct = env.acct(w.mint);
    const out = env.parseOutgoing(w.outPda);
    let abiOk = false;
    if (out && out.callData) {
      const cd = out.callData;
      abiOk = cd.subarray(12, 32).equals(remote) && new PublicKey(cd.subarray(32, 64)).equals(w.mint) && cd[95] === 9;
    }
    const mintAuth = mintAcct ? new PublicKey(Buffer.from(mintAcct.data).subarray(4, 36)).toBase58() : null;
    cell("C25", "wrap_token creates mint + registration message", w.ok && !!mintAcct && mintAuth === w.mint.toBase58() && out.sender === BRIDGE_ID.toBase58() && abiOk, `ok=${w.ok} mint_auth_is_mint=${mintAuth === w.mint.toBase58()} sender_is_bridge=${out?.sender === BRIDGE_ID.toBase58()} abi_ok=${abiOk} err=${w.err}`);
    const dup = env.wrapToken(9, "Test USD", "TUSD", remote, 9);
    cell("C26", "wrap_token identical re-register", !dup.ok, `err=${dup.err}`);
    const dupRemote = env.wrapToken(9, "Test USD", "TUSD", remote, 0);
    cell("C27", "wrap same remote_token different scaler (duplicate registration)", dupRemote.ok && !dupRemote.mint.equals(w.mint), `ok=${dupRemote.ok} different_mint=${!dupRemote.mint.equals(w.mint)}`);
    const bigScaler = env.wrapToken(9, "Big Scaler", "BIG", remote, 200);
    cell("C28", "wrap scaler_exponent=200 accepted on Solana", bigScaler.ok, `ok=${bigScaler.ok} err=${bigScaler.err}`);
    // C29 wrapped finalize mint
    const recipient = Keypair.generate().publicKey;
    const recipAcct = env.createTokenAccount(recipient, w.mint, TOKEN_2022_PROGRAM_ID);
    const p = env.proveSingle(0, SENDER, msgWrapped(w.mint, recipAcct, 500_000_000));
    const r = env.relay(p.msgPda, [env.meta(w.mint, false, true), env.meta(recipAcct, false, true), env.meta(TOKEN_2022_PROGRAM_ID)]);
    cell("C29", "wrapped finalize mints exact", r.ok && env.tokenBal(recipAcct) === 500_000_000 && env.mintSupply(w.mint) === 500_000_000, `ok=${r.ok} recip=${env.tokenBal(recipAcct)} supply=${env.mintSupply(w.mint)} err=${r.err}`);
    // C30 fake mint lookalike: copy mint account data to attacker pubkey
    const fakeMint = Keypair.generate().publicKey;
    const realData = env.acct(w.mint);
    env.svm.setAccount(fakeMint, { lamports: Number(realData.lamports), data: new Uint8Array(realData.data), owner: TOKEN_2022_PROGRAM_ID, executable: false, rentEpoch: 0 });
    const fakeAcct = env.createTokenAccount(recipient, fakeMint, TOKEN_2022_PROGRAM_ID);
    const p2 = env.proveSingle(1, SENDER, msgWrapped(fakeMint, fakeAcct, 1000));
    const r2 = env.relay(p2.msgPda, [env.meta(fakeMint, false, true), env.meta(fakeAcct, false, true), env.meta(TOKEN_2022_PROGRAM_ID)]);
    cell("C30", "wrapped finalize with lookalike mint (copied metadata)", !r2.ok, `err=${r2.err}`);
    // C31 burn back (user-owned account)
    const userAcct = env.createTokenAccount(env.user.publicKey, w.mint, TOKEN_2022_PROGRAM_ID);
    const p3 = env.proveSingle(2, SENDER, msgWrapped(w.mint, userAcct, 300_000_000));
    env.relay(p3.msgPda, [env.meta(w.mint, false, true), env.meta(userAcct, false, true), env.meta(TOKEN_2022_PROGRAM_ID)]);
    const supplyBefore = env.mintSupply(w.mint);
    const burnRes = env.bridgeWrapped(env.user, userAcct, w.mint, TO20, 200_000_000);
    const bout = env.parseOutgoing(burnRes.outPda);
    cell("C31", "bridge_wrapped_token burns exact, remote from metadata", burnRes.ok && env.mintSupply(w.mint) === supplyBefore - 200_000_000 && bout.remoteToken === remote.toString("hex"), `ok=${burnRes.ok} supply ${supplyBefore}->${env.mintSupply(w.mint)} remote=${bout.remoteToken} err=${burnRes.err}`);
    // C32 bridge_spl on wrapped mint
    const splOnWrapped = env.bridgeSpl(env.user, userAcct, w.mint, TO20, remote, 1000, TOKEN_2022_PROGRAM_ID);
    cell("C32", "bridge_spl rejects wrapped mint", !splOnWrapped.ok, `err=${splOnWrapped.err}`);
    // C33 bridge_wrapped_token on classic SPL mint
    const classicMint = env.createMint(6, env.payer).publicKey;
    const classicAcct = env.createTokenAccount(env.user.publicKey, classicMint);
    env.mintTo(classicMint, classicAcct, env.payer, 1000, 6);
    const wrappedOnClassic = env.bridgeWrapped(env.user, classicAcct, classicMint, TO20, 100);
    cell("C33", "bridge_wrapped_token rejects classic SPL mint", !wrappedOnClassic.ok, `err=${wrappedOnClassic.err}`);
    // C34 registration spoof via bridge_call
    const spoof = env.bridgeCall(env.attacker, { ty: 0, to: Buffer.alloc(20), value: 0n, data: abiRegister(remote, w.mint, 9) });
    const sout = env.parseOutgoing(spoof.outPda);
    cell("C34", "bridge_call registration spoof has sender != bridge program", spoof.ok && sout.sender === env.attacker.publicKey.toBase58(), `ok=${spoof.ok} sender=${sout.sender}`);
  }
  // C35 relayer signer drain
  {
    const env = new Env();
    const drainIx = {
      program: SystemProgram.programId,
      accounts: [
        { pubkey: env.relayer.publicKey, writable: true, signer: true },
        { pubkey: env.attacker.publicKey, writable: true, signer: false },
      ],
      data: systemTransferIxData(1_000_000_000),
    };
    const p = env.proveSingle(0, SENDER, msgCall([drainIx]));
    const relayerBefore = env.bal(env.relayer.publicKey);
    const attackerBefore = env.bal(env.attacker.publicKey);
    const r = env.relay(p.msgPda, [
      env.meta(env.relayer.publicKey, true, true),
      env.meta(env.attacker.publicKey, false, true),
      env.meta(SystemProgram.programId),
    ], env.relayer);
    const relayerDelta = relayerBefore - env.bal(env.relayer.publicKey);
    const attackerDelta = env.bal(env.attacker.publicKey) - attackerBefore;
    cell("C35a", "relay CPI spends tx signer's SOL (signer confusion)", r.ok && attackerDelta === 1_000_000_000 && relayerDelta > 1_000_000_000, `ok=${r.ok} attacker_delta=${attackerDelta} relayer_delta=${relayerDelta} (1 SOL + fee) err=${r.err}`);
    // control: signer = CPI authority
    const authority = pda([Buffer.from("bridge_cpi_authority"), SENDER]);
    env.svm.airdrop(authority, BigInt(2_000_000_000));
    const authIx = {
      program: SystemProgram.programId,
      accounts: [
        { pubkey: authority, writable: true, signer: true },
        { pubkey: env.attacker.publicKey, writable: true, signer: false },
      ],
      data: systemTransferIxData(1_000_000_000),
    };
    const p2 = env.proveSingle(1, SENDER, msgCall([authIx]));
    const atk2Before = env.bal(env.attacker.publicKey);
    const r2 = env.relay(p2.msgPda, [
      env.meta(authority, false, true),
      env.meta(env.attacker.publicKey, false, true),
      env.meta(SystemProgram.programId),
    ], env.relayer);
    cell("C35b", "control: CPI-authority signer spends authority funds", r2.ok && env.bal(env.attacker.publicKey) - atk2Before === 1_000_000_000 && env.bal(authority) === 1_000_000_000, `ok=${r2.ok} authority_bal=${env.bal(authority)}`);
    // control: signer = third party not signing tx
    const third = Keypair.generate().publicKey;
    env.svm.airdrop(third, BigInt(2_000_000_000));
    const thirdIx = {
      program: SystemProgram.programId,
      accounts: [
        { pubkey: third, writable: true, signer: true },
        { pubkey: env.attacker.publicKey, writable: true, signer: false },
      ],
      data: systemTransferIxData(1_000_000_000),
    };
    const p3 = env.proveSingle(2, SENDER, msgCall([thirdIx]));
    const r3 = env.relay(p3.msgPda, [
      env.meta(third, false, true),
      env.meta(env.attacker.publicKey, false, true),
      env.meta(SystemProgram.programId),
    ], env.relayer);
    cell("C35c", "control: non-signer third-party signer meta fails", !r3.ok && env.incomingExecuted(p3.msgPda) === false, `err=${r3.err} executed=${env.incomingExecuted(p3.msgPda)}`);
  }
  // C36 self-CPI / reentrancy
  {
    const env = new Env();
    const authority = pda([Buffer.from("bridge_cpi_authority"), SENDER]);
    env.svm.airdrop(authority, BigInt(5_000_000_000));
    const salt = env.salt();
    const outPda = env.outgoingPda(salt);
    const innerData = Buffer.concat([ixDisc("bridge_call"), salt, callBytes({ ty: 0, to: TO20, value: 0n, data: Buffer.from("hello") })]);
    const selfIx = {
      program: BRIDGE_ID,
      accounts: [
        { pubkey: authority, writable: true, signer: true },
        { pubkey: authority, writable: true, signer: true },
        { pubkey: env.receiver.publicKey, writable: true, signer: false },
        { pubkey: env.bridgePda, writable: true, signer: false },
        { pubkey: outPda, writable: true, signer: false },
        { pubkey: SystemProgram.programId, writable: false, signer: false },
      ],
      data: innerData,
    };
    const p = env.proveSingle(0, SENDER, msgCall([selfIx]));
    const r = env.relay(p.msgPda, [
      env.meta(authority, false, true),
      env.meta(env.receiver.publicKey, false, true),
      env.meta(env.bridgePda, false, true),
      env.meta(outPda, false, true),
      env.meta(SystemProgram.programId),
    ], env.relayer);
    const created = env.parseOutgoing(outPda);
    cell("C36a", "self-CPI relay->bridge_call reentry", true, `relay_ok=${r.ok} err=${r.err} outgoing_created=${!!created} sender=${created?.sender}`);
    // reentry into relay_message of same message, inner relay given full finalize accounts
    const reenterIx = {
      program: BRIDGE_ID,
      accounts: [
        { pubkey: Keypair.generate().publicKey, writable: true, signer: false }, // placeholder replaced below
        { pubkey: env.bridgePda, writable: false, signer: false },
        { pubkey: env.solVault, writable: true, signer: false },
        { pubkey: env.user.publicKey, writable: true, signer: false },
        { pubkey: SystemProgram.programId, writable: false, signer: false },
      ],
      data: ixDisc("relay_message"),
    };
    // message PDA depends on data which contains the PDA itself: iterate to fixed point via two-pass build
    let data2 = Buffer.concat([u8(1), u8(0), env.user.publicKey.toBuffer(), u64le(1000), vec([ixBytes(reenterIx)])]);
    const hash2 = leafHash(2, SENDER, data2);
    const selfPda = pda([Buffer.from("incoming_message"), hash2]);
    reenterIx.accounts[0].pubkey = selfPda;
    data2 = Buffer.concat([u8(1), u8(0), env.user.publicKey.toBuffer(), u64le(1000), vec([ixBytes(reenterIx)])]);
    const hash2b = leafHash(2, SENDER, data2);
    const selfPda2 = pda([Buffer.from("incoming_message"), hash2b]);
    // self-reference cannot reach a fixed point; instead reenter relay of a DIFFERENT proven message
    const pOther = env.proveSingle(1, SENDER, msgSol(env.user.publicKey, 2000));
    reenterIx.accounts[0].pubkey = pOther.msgPda;
    data2 = Buffer.concat([u8(1), u8(0), env.user.publicKey.toBuffer(), u64le(1000), vec([ixBytes(reenterIx)])]);
    const p3 = env.proveSingle(2, SENDER, data2);
    const userBefore = env.bal(env.user.publicKey);
    const r3 = env.relay(p3.msgPda, [
      env.meta(env.solVault, false, true),
      env.meta(env.user.publicKey, false, true),
      env.meta(SystemProgram.programId),
      env.meta(pOther.msgPda, false, true),
      env.meta(env.bridgePda),
    ], env.relayer);
    const userDelta = env.bal(env.user.publicKey) - userBefore;
    cell("C36b", "reentry relay->relay other message (nested execute)", true, `relay_ok=${r3.ok} err=${r3.err} user_delta=${userDelta} outer_executed=${env.incomingExecuted(p3.msgPda)} inner_executed=${env.incomingExecuted(pOther.msgPda)}`);
  }
  // C37 pause
  {
    const env = new Env({ paused: true });
    const reg = env.registerRoot([leafHash(0, SENDER, msgSol(env.user.publicKey, 1))]);
    const bs = env.bridgeSol(env.user, TO20, 1000);
    cell("C37a", "paused: register + bridge_sol blocked", !reg.ok && !bs.ok, `register=${reg.err} bridge_sol=${bs.err}`);
  }
  {
    const env = new Env();
    const p = env.proveSingle(0, SENDER, msgSol(env.user.publicKey, 1000));
    env.paused = true;
    env.writeBridge({});
    const r = env.relay(p.msgPda, [env.meta(env.solVault, false, true), env.meta(env.user.publicKey, false, true), env.meta(SystemProgram.programId)]);
    cell("C37b", "paused: relay blocked (exits frozen too)", !r.ok, `err=${r.err}`);
  }
  // C38 gas + target=0
  {
    const env = new Env();
    const recvBefore = env.bal(env.receiver.publicKey);
    const bs = env.bridgeSol(env.user, TO20, 1000);
    const delta = env.bal(env.receiver.publicKey) - recvBefore;
    env.svm.setClock(new Clock(100n, 0n, 0n, 0n, 3601n));
    const recvBefore2 = env.bal(env.receiver.publicKey);
    const bs2 = env.bridgeSol(env.user, TO20, 1000);
    const delta2 = env.bal(env.receiver.publicKey) - recvBefore2;
    cell("C38a", "gas exact 125,000; window refresh keeps fee at min", bs.ok && delta === 125_000 && bs2.ok && delta2 === 125_000, `delta=${delta} delta_after_warp=${delta2} fee=${env.bridgeState().currentBaseFee}`);
  }
  {
    const env = new Env({ target: 0n });
    const first = env.bridgeSol(env.user, TO20, 1000);
    env.svm.setClock(new Clock(100n, 0n, 0n, 0n, 3601n));
    const bs = env.bridgeSol(env.user, TO20, 1000);
    cell("C38b", "gas target=0 panics after window expiry with usage", first.ok && !bs.ok, `first_ok=${first.ok} err=${bs.err} logs_tail=${bs.logs.slice(-3).join(" | ")}`);
  }
  // C40 buffered prove + buffer close refund
  {
    const env = new Env();
    const recipient = Keypair.generate().publicKey;
    const data = msgSol(recipient, 777);
    const leaves = [leafHash(0, SENDER, data)];
    const reg = env.registerRoot(leaves);
    env.lastRootPda = reg.rootPda;
    const buffer = Keypair.generate();
    const owner = env.user;
    const initIx = env.ix(BRIDGE_ID, [
      env.meta(env.payer.publicKey, true, true),
      env.meta(env.bridgePda),
      env.meta(buffer.publicKey, true, true),
      env.meta(SystemProgram.programId),
    ], Buffer.concat([ixDisc("initialize_prove_buffer"), u64le(data.length), u64le(1)]));
    // prove buffer init: payer is owner? owner recorded = payer. Use payer as owner.
    const initRes = env.send([initIx], [buffer]);
    const half = Math.floor(data.length / 2);
    const appendIx = (chunk, discName, signer) => env.ix(BRIDGE_ID, [
      env.meta(signer.publicKey, true, true),
      env.meta(buffer.publicKey, false, true),
    ], Buffer.concat([ixDisc(discName), discName.endsWith("data") ? vecU8(chunk) : vec(chunk)]));
    const unauthorized = env.send([appendIx(data.subarray(0, half), "append_to_prove_buffer_data", env.attacker)], [env.attacker]);
    const a1 = env.send([appendIx(data.subarray(0, half), "append_to_prove_buffer_data", env.payer)], []);
    const a2 = env.send([appendIx(data.subarray(half), "append_to_prove_buffer_data", env.payer)], []);
    // over-capacity probe on a SEPARATE buffer so the main buffer stays provable
    const buffer2 = Keypair.generate();
    const init2 = env.send([env.ix(BRIDGE_ID, [
      env.meta(env.payer.publicKey, true, true),
      env.meta(env.bridgePda),
      env.meta(buffer2.publicKey, true, true),
      env.meta(SystemProgram.programId),
    ], Buffer.concat([ixDisc("initialize_prove_buffer"), u64le(10), u64le(0)]))], [buffer2]);
    const over = env.send([env.ix(BRIDGE_ID, [
      env.meta(env.payer.publicKey, true, true),
      env.meta(buffer2.publicKey, false, true),
    ], Buffer.concat([ixDisc("append_to_prove_buffer_data"), vecU8(Buffer.alloc(400, 5))]))], []);
    const hash = leafHash(0, SENDER, data);
    const msgPda = pda([Buffer.from("incoming_message"), hash]);
    const payerBefore = env.bal(env.payer.publicKey);
    const proveIx = env.ix(BRIDGE_ID, [
      env.meta(env.payer.publicKey, true, true),
      env.meta(reg.rootPda),
      env.meta(msgPda, false, true),
      env.meta(env.bridgePda),
      env.meta(env.payer.publicKey, true, true),
      env.meta(buffer.publicKey, false, true),
      env.meta(SystemProgram.programId),
    ], Buffer.concat([ixDisc("prove_message_buffered"), u64le(0), SENDER, hash]));
    const pr = env.send([proveIx], []);
    const bufferGone = env.acct(buffer.publicKey) === null;
    cell("C40", "buffered prove: unauthorized append fails, chunks ok, over-capacity fails, prove ok + buffer closed", initRes.ok && !unauthorized.ok && a1.ok && a2.ok && !over.ok && pr.ok && bufferGone, `init=${initRes.ok} unauth=${unauthorized.err} over=${over.err} prove_ok=${pr.ok} buffer_closed=${bufferGone} prove_err=${pr.err}`);
  }
  // C41 call buffer
  {
    const env = new Env();
    const buffer = Keypair.generate();
    const initIx = env.ix(BRIDGE_ID, [
      env.meta(env.payer.publicKey, true, true),
      env.meta(env.bridgePda),
      env.meta(buffer.publicKey, true, true),
      env.meta(SystemProgram.programId),
    ], Buffer.concat([ixDisc("initialize_call_buffer"), u8(0), TO20, u128le(0), vecU8(Buffer.alloc(60, 7)), u64le(100)]));
    const initRes = env.send([initIx], [buffer]);
    const appendIx = env.ix(BRIDGE_ID, [
      env.meta(env.payer.publicKey, true, true),
      env.meta(buffer.publicKey, false, true),
    ], Buffer.concat([ixDisc("append_to_call_buffer"), vecU8(Buffer.alloc(60, 9))]));
    const over = env.send([appendIx], []);
    const salt = env.salt();
    const outPda = env.outgoingPda(salt);
    const bcIx = env.ix(BRIDGE_ID, [
      env.meta(env.payer.publicKey, true, true),
      env.meta(env.user.publicKey, true, true),
      env.meta(env.receiver.publicKey, false, true),
      env.meta(env.bridgePda, false, true),
      env.meta(env.payer.publicKey, true, true),
      env.meta(buffer.publicKey, false, true),
      env.meta(outPda, false, true),
      env.meta(SystemProgram.programId),
    ], Buffer.concat([ixDisc("bridge_call_buffered"), salt]));
    const bc = env.send([bcIx], [env.user]);
    const out = env.parseOutgoing(outPda);
    cell("C41", "call buffer: over-capacity append fails, bridge_call_buffered ok + buffer closed", initRes.ok && !over.ok && bc.ok && env.acct(buffer.publicKey) === null && out?.callData?.length === 60, `init=${initRes.ok} over=${over.err} bc_ok=${bc.ok} data_len=${out?.callData?.length} bc_err=${bc.err}`);
  }
  // C43 bool byte 2
  {
    const env = new Env();
    const authority = pda([Buffer.from("bridge_cpi_authority"), SENDER]);
    const badIx = Buffer.concat([
      SystemProgram.programId.toBuffer(),
      u32le(2),
      Buffer.concat([authority.toBuffer(), u8(1), u8(2)]),
      Buffer.concat([env.attacker.publicKey.toBuffer(), u8(1), u8(0)]),
      vecU8(systemTransferIxData(1000)),
    ]);
    const data = Buffer.concat([u8(0), u32le(1), badIx]);
    const p = env.proveSingle(0, SENDER, data);
    cell("C43", "prove message with is_signer byte = 2", !p.ok, `err=${p.err} logs_tail=${p.logs.slice(-3).join(" | ")}`);
  }
  // C44 trailing bytes
  {
    const env = new Env();
    const recipient = Keypair.generate().publicKey;
    const data = Buffer.concat([msgSol(recipient, 4242), Buffer.from([0xff])]);
    const p = env.proveSingle(0, SENDER, data);
    let relayOk = false;
    if (p.ok) {
      const r = env.relay(p.msgPda, [env.meta(env.solVault, false, true), env.meta(recipient, false, true), env.meta(SystemProgram.programId)]);
      relayOk = r.ok && env.bal(recipient) === 4242;
    }
    cell("C44", "prove message with trailing byte (observe)", true, `prove_ok=${p.ok} prove_err=${p.err} relay_ok=${relayOk}`);
  }
  // C46 unauthorized release attempts
  {
    const env = new Env();
    const fake = Keypair.generate().publicKey;
    const r1 = env.relay(fake, [env.meta(env.solVault, false, true), env.meta(env.user.publicKey, false, true), env.meta(SystemProgram.programId)]);
    const bs = env.bridgeSol(env.user, TO20, 1000);
    const r2 = env.relay(bs.outPda, [env.meta(env.solVault, false, true), env.meta(env.user.publicKey, false, true), env.meta(SystemProgram.programId)]);
    const p = env.prove(0, SENDER, msgSol(env.user.publicKey, 1), [leafHash(0, SENDER, msgSol(env.user.publicKey, 1))], 0, { rootPda: fake });
    cell("C46", "relay nonexistent / outgoing-as-incoming; prove vs fake root", !r1.ok && !r2.ok && !p.ok, `r1=${r1.err} r2=${r2.err} prove=${p.err}`);
  }
  // C47 decimals conservation
  {
    const env = new Env();
    const w = env.wrapToken(9, "Dec Test", "DEC", Buffer.from("cbb7c0000ab88b473b1f5afd9ef808440eed33bf", "hex"), 9);
    const userAcct = env.createTokenAccount(env.user.publicKey, w.mint, TOKEN_2022_PROGRAM_ID);
    const p = env.proveSingle(0, SENDER, msgWrapped(w.mint, userAcct, 1_500_000_000));
    const r = env.relay(p.msgPda, [env.meta(w.mint, false, true), env.meta(userAcct, false, true), env.meta(TOKEN_2022_PROGRAM_ID)]);
    const burn = env.bridgeWrapped(env.user, userAcct, w.mint, TO20, 1_500_000_000);
    cell("C47", "wrapped 9dp mint/burn 1.5 tokens exact round trip", r.ok && burn.ok && env.mintSupply(w.mint) === 0 && env.tokenBal(userAcct) === 0, `mint_ok=${r.ok} burn_ok=${burn.ok} supply=${env.mintSupply(w.mint)}`);
  }
  // C49 zero amount
  {
    const env = new Env();
    const bs = env.bridgeSol(env.user, TO20, 0);
    const out = env.parseOutgoing(bs.outPda);
    cell("C49", "bridge_sol zero amount creates message", bs.ok && out.amount === 0, `ok=${bs.ok} amount=${out.amount}`);
  }
  // C48 base_relayer suite
  {
    const svm = new LiteSVM();
    svm.addProgramFromFile(RELAYER_ID, "base_relayer.so");
    const payer = Keypair.generate();
    const guardian = Keypair.generate();
    const receiver = Keypair.generate();
    for (const kp of [payer, guardian, receiver]) svm.airdrop(kp.publicKey, BigInt(100_000_000_000));
    const cfgPda = pda([Buffer.from("config")], RELAYER_ID);
    const cfg = Buffer.alloc(168);
    acctDisc("Cfg").copy(cfg, 0);
    cfg.writeBigUInt64LE(0n, 8);
    guardian.publicKey.toBuffer().copy(cfg, 16);
    cfg.writeBigUInt64LE(5_000_000n, 48);
    cfg.writeBigUInt64LE(2n, 56);
    cfg.writeBigUInt64LE(3600n, 64);
    cfg.writeBigUInt64LE(1n, 72);
    cfg.writeBigUInt64LE(1n, 80);
    cfg.writeBigUInt64LE(0n, 88);
    cfg.writeBigInt64LE(0n, 96);
    cfg.writeBigUInt64LE(100_000n, 104);
    cfg.writeBigUInt64LE(5_000_000n, 112);
    cfg.writeBigUInt64LE(1_000_000n, 120);
    cfg.writeBigUInt64LE(1_000_000n, 128);
    receiver.publicKey.toBuffer().copy(cfg, 136);
    svm.setAccount(cfgPda, { lamports: 10_000_000_000, data: new Uint8Array(cfg), owner: RELAYER_ID, executable: false, rentEpoch: 0 });
    const envLike = { svm };
    function sendR(ixs, signers = []) {
      svm.expireBlockhash();
      const tx = new Transaction();
      tx.add(ComputeBudgetProgram.setComputeUnitLimit({ units: 1_400_000 }));
      for (const ix of ixs) tx.add(ix);
      tx.recentBlockhash = svm.latestBlockhash();
      tx.feePayer = payer.publicKey;
      tx.sign(payer, ...signers);
      const res = svm.sendTransaction(tx);
      if (res instanceof FailedTransactionMetadata) return { ok: false, logs: res.meta().logs(), err: extractErr(res.meta().logs(), res) };
      return { ok: true, logs: res.logs(), err: null };
    }
    let saltN = 1;
    function pay(outgoing, gasLimit, recv = receiver.publicKey) {
      const salt = Buffer.alloc(32); salt.writeUInt32LE(saltN++);
      const mtr = pda([Buffer.from("mtr"), salt], RELAYER_ID);
      const ix = new TransactionInstruction({
        programId: RELAYER_ID,
        keys: [
          { pubkey: payer.publicKey, isSigner: true, isWritable: true },
          { pubkey: cfgPda, isSigner: false, isWritable: true },
          { pubkey: recv, isSigner: false, isWritable: true },
          { pubkey: mtr, isSigner: false, isWritable: true },
          { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
        ],
        data: Buffer.concat([ixDisc("pay_for_relay"), salt, outgoing.toBuffer(), u64le(gasLimit)]),
      });
      return { ...sendR([ix]), mtr };
    }
    const outgoing = Keypair.generate().publicKey;
    const recvBefore = Number(svm.getBalance(receiver.publicKey));
    const p1 = pay(outgoing, 1_000_000);
    const recvDelta = Number(svm.getBalance(receiver.publicKey)) - recvBefore;
    const mtrAcct = svm.getAccount(p1.mtr);
    const mtrNonce = mtrAcct ? Number(Buffer.from(mtrAcct.data).readBigUInt64LE(8)) : null;
    const dup = pay(outgoing, 1_000_000);
    const fake = pay(Keypair.generate().publicKey, 500_000);
    const tooLow = pay(outgoing, 99_999);
    const tooHigh = pay(outgoing, 5_000_001);
    const wrongRecv = pay(outgoing, 1_000_000, payer.publicKey);
    cell("C48", "base_relayer pay_for_relay: exact cost, dup ok, fake outgoing ok, limits enforced", p1.ok && recvDelta === 1_000_000 && mtrNonce === 0 && dup.ok && fake.ok && !tooLow.ok && !tooHigh.ok && !wrongRecv.ok, `cost=${recvDelta} mtr_nonce=${mtrNonce} dup_ok=${dup.ok} fake_ok=${fake.ok} low=${tooLow.err} high=${tooHigh.err} wrong_recv=${wrongRecv.err}`);
  }

  // C50 CPI-originated bridge_sol with propagated tx signer (hook-reentry primitive)
  {
    const env = new Env();
    const salt = env.salt();
    const outPda = env.outgoingPda(salt);
    const innerData = Buffer.concat([ixDisc("bridge_sol"), salt, TO20, u64le(1_000_000_000), opt(null)]);
    const ix = {
      program: BRIDGE_ID,
      accounts: [
        { pubkey: env.relayer.publicKey, writable: true, signer: true },
        { pubkey: env.relayer.publicKey, writable: true, signer: true },
        { pubkey: env.receiver.publicKey, writable: true, signer: false },
        { pubkey: env.solVault, writable: true, signer: false },
        { pubkey: env.bridgePda, writable: true, signer: false },
        { pubkey: outPda, writable: true, signer: false },
        { pubkey: SystemProgram.programId, writable: false, signer: false },
      ],
      data: innerData,
    };
    const p = env.proveSingle(0, SENDER, msgCall([ix]));
    const relayerBefore = env.bal(env.relayer.publicKey);
    const vaultBefore = env.bal(env.solVault);
    const r = env.relay(p.msgPda, [
      env.meta(env.relayer.publicKey, true, true),
      env.meta(env.receiver.publicKey, false, true),
      env.meta(env.solVault, false, true),
      env.meta(env.bridgePda, false, true),
      env.meta(outPda, false, true),
      env.meta(SystemProgram.programId),
    ], env.relayer);
    const out = env.parseOutgoing(outPda);
    cell("C50", "CPI-originated bridge_sol spends tx signer's SOL (reentry primitive)", r.ok && env.bal(env.solVault) - vaultBefore === 1_000_000_000 && out?.sender === env.relayer.publicKey.toBase58(), `ok=${r.ok} vault_delta=${env.bal(env.solVault) - vaultBefore} sender_is_relayer=${out?.sender === env.relayer.publicKey.toBase58()} err=${r.err}`);
  }
  // C51 hook mint not screened by bridge
  {
    const env = new Env();
    const { createInitializeTransferHookInstruction } = await import("@solana/spl-token");
    const mintKp = Keypair.generate();
    const hookProgram = Keypair.generate().publicKey;
    const len = getMintLen([ExtensionType.TransferHook]);
    const rent = env.svm.minimumBalanceForRentExemption(BigInt(len));
    const createRes = env.send([
      SystemProgram.createAccount({ fromPubkey: env.payer.publicKey, newAccountPubkey: mintKp.publicKey, lamports: Number(rent), space: len, programId: TOKEN_2022_PROGRAM_ID }),
      createInitializeTransferHookInstruction(mintKp.publicKey, env.payer.publicKey, hookProgram, TOKEN_2022_PROGRAM_ID),
      createInitializeMintInstruction(mintKp.publicKey, 6, env.payer.publicKey, null, TOKEN_2022_PROGRAM_ID),
    ], [mintKp]);
    const userAcctKp = Keypair.generate();
    const acctRent = env.svm.minimumBalanceForRentExemption(BigInt(293));
    const acctRes = env.send([
      SystemProgram.createAccount({ fromPubkey: env.payer.publicKey, newAccountPubkey: userAcctKp.publicKey, lamports: Number(acctRent), space: 293, programId: TOKEN_2022_PROGRAM_ID }),
      createInitializeAccount3Instruction(userAcctKp.publicKey, mintKp.publicKey, env.user.publicKey, TOKEN_2022_PROGRAM_ID),
    ], [userAcctKp]);
    const userAcct = userAcctKp.publicKey;
    env.mintTo(mintKp.publicKey, userAcct, env.payer, 1000, 6, TOKEN_2022_PROGRAM_ID);
    const lock = env.bridgeSpl(env.user, userAcct, mintKp.publicKey, TO20, Buffer.from("8372c0848971642da97cf5d7a44a6587cfa2d6f4", "hex"), 1000, TOKEN_2022_PROGRAM_ID);
    cell("C51", "bridge_spl on transfer-hook mint: no bridge screening (fails in token hook path)", createRes.ok && !lock.ok, `mint_ok=${createRes.ok} lock_err=${lock.err} logs_tail=${lock.logs.slice(-4).join(" | ")}`);
  }
  // C52 guardian setters: set_gas_target(0) + set_pause_status via instructions
  {
    const env = new Env();
    const setTarget = env.ix(BRIDGE_ID, [
      env.meta(env.bridgePda, false, true),
      env.meta(env.guardian.publicKey, true, true),
    ], Buffer.concat([ixDisc("set_gas_target"), u64le(0)]));
    const r1 = env.send([setTarget], [env.guardian]);
    const targetNow = Number(Buffer.from(env.acct(env.bridgePda).data).readBigUInt64LE(57));
    const setPause = env.ix(BRIDGE_ID, [
      env.meta(env.bridgePda, false, true),
      env.meta(env.guardian.publicKey, true, true),
    ], Buffer.concat([ixDisc("set_pause_status"), u8(1)]));
    const r2 = env.send([setPause], [env.guardian]);
    const bs = env.bridgeSol(env.user, TO20, 1000);
    cell("C52", "guardian setters accept target=0 and pause via instructions", r1.ok && targetNow === 0 && r2.ok && env.bridgeState().paused && !bs.ok, `set_target_ok=${r1.ok} target=${targetNow} set_pause_ok=${r2.ok} paused=${env.bridgeState().paused} bridge_sol=${bs.err}`);
  }
  // C53 partner rotation dedup
  {
    const env = new Env({ partnerThreshold: 2 });
    // partner signers: one entry with old=KP, new=K2
    const entry = Buffer.concat([KP.addr, u8(1), K2.addr]);
    const data = Buffer.concat([acctDisc("Signers"), vec([entry])]);
    env.svm.setAccount(env.partnerConfig, { lamports: 10_000_000_000, data: new Uint8Array(data), owner: PARTNER_ID, executable: false, rentEpoch: 0 });
    const leaves = [leafHash(0, SENDER, msgSol(env.user.publicKey, 1000))];
    const both = env.registerRoot(leaves, { signerKeys: [K1, KP, K2] });
    cell("C53", "partner old+new rotation sigs count once (threshold 2 fails)", !both.ok, `err=${both.err}`);
  }
  // C54 outgoing salt reuse
  {
    const env = new Env();
    const salt = env.salt();
    const outPda = env.outgoingPda(salt);
    const mk = () => env.ix(BRIDGE_ID, [
      env.meta(env.payer.publicKey, true, true),
      env.meta(env.user.publicKey, true, true),
      env.meta(env.receiver.publicKey, false, true),
      env.meta(env.solVault, false, true),
      env.meta(env.bridgePda, false, true),
      env.meta(outPda, false, true),
      env.meta(SystemProgram.programId),
    ], Buffer.concat([ixDisc("bridge_sol"), salt, TO20, u64le(1000), opt(null)]));
    const first = env.send([mk()], [env.user]);
    const second = env.send([mk()], [env.user]);
    cell("C54", "outgoing salt reuse fails init", first.ok && !second.ok, `first_ok=${first.ok} second=${second.err}`);
  }
  // C56 transfer+call atomicity: failing ix reverts transfer
  {
    const env = new Env();
    const authority = pda([Buffer.from("bridge_cpi_authority"), SENDER]);
    env.svm.airdrop(authority, BigInt(500_000_000));
    const recipient = Keypair.generate().publicKey;
    const failIx = {
      program: SystemProgram.programId,
      accounts: [
        { pubkey: authority, writable: true, signer: true },
        { pubkey: env.attacker.publicKey, writable: true, signer: false },
      ],
      data: systemTransferIxData(1_000_000_000),
    };
    const p = env.proveSingle(0, SENDER, msgSol(recipient, 2_000_000_000, [failIx]));
    const r = env.relay(p.msgPda, [
      env.meta(env.solVault, false, true),
      env.meta(recipient, false, true),
      env.meta(SystemProgram.programId),
      env.meta(authority, false, true),
      env.meta(env.attacker.publicKey, false, true),
    ], env.relayer);
    cell("C56", "transfer+call atomicity: failing ix reverts transfer", !r.ok && env.bal(recipient) === 0 && env.incomingExecuted(p.msgPda) === false, `err=${r.err} recipient_bal=${env.bal(recipient)} executed=${env.incomingExecuted(p.msgPda)}`);
  }

  // C57 base_relayer zero-config panic (denominator 0 / target 0 accepted by setters, pay panics)
  {
    const svm = new LiteSVM();
    svm.addProgramFromFile(RELAYER_ID, "base_relayer.so");
    const payer = Keypair.generate();
    const guardian = Keypair.generate();
    const receiver = Keypair.generate();
    for (const kp of [payer, guardian, receiver]) svm.airdrop(kp.publicKey, BigInt(100_000_000_000));
    const cfgPda = pda([Buffer.from("config")], RELAYER_ID);
    function writeCfg(target, denominator) {
      const cfg = Buffer.alloc(168);
      acctDisc("Cfg").copy(cfg, 0);
      guardian.publicKey.toBuffer().copy(cfg, 16);
      cfg.writeBigUInt64LE(BigInt(target), 48);
      cfg.writeBigUInt64LE(BigInt(denominator), 56);
      cfg.writeBigUInt64LE(3600n, 64);
      cfg.writeBigUInt64LE(1n, 72);
      cfg.writeBigUInt64LE(1n, 80);
      cfg.writeBigUInt64LE(125_000n, 88);
      cfg.writeBigInt64LE(0n, 96);
      cfg.writeBigUInt64LE(100_000n, 104);
      cfg.writeBigUInt64LE(5_000_000n, 112);
      cfg.writeBigUInt64LE(1_000_000n, 120);
      cfg.writeBigUInt64LE(1_000_000n, 128);
      receiver.publicKey.toBuffer().copy(cfg, 136);
      svm.setAccount(cfgPda, { lamports: 10_000_000_000, data: new Uint8Array(cfg), owner: RELAYER_ID, executable: false, rentEpoch: 0 });
    }
    function pay() {
      svm.expireBlockhash();
      const salt = Buffer.alloc(32); salt.writeUInt32LE(99);
      const mtr = pda([Buffer.from("mtr"), salt], RELAYER_ID);
      const ix = new TransactionInstruction({
        programId: RELAYER_ID,
        keys: [
          { pubkey: payer.publicKey, isSigner: true, isWritable: true },
          { pubkey: cfgPda, isSigner: false, isWritable: true },
          { pubkey: receiver.publicKey, isSigner: false, isWritable: true },
          { pubkey: mtr, isSigner: false, isWritable: true },
          { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
        ],
        data: Buffer.concat([ixDisc("pay_for_relay"), salt, Keypair.generate().publicKey.toBuffer(), u64le(1_000_000)]),
      });
      const tx = new Transaction();
      tx.add(ComputeBudgetProgram.setComputeUnitLimit({ units: 1_400_000 }));
      tx.add(ix);
      tx.recentBlockhash = svm.latestBlockhash();
      tx.feePayer = payer.publicKey;
      tx.sign(payer);
      const res = svm.sendTransaction(tx);
      if (res instanceof FailedTransactionMetadata) return { ok: false, logs: res.meta().logs() };
      return { ok: true, logs: res.logs() };
    }
    writeCfg(5_000_000, 0);
    svm.setClock(new Clock(100n, 0n, 0n, 0n, 3601n));
    const denom0 = pay();
    writeCfg(0, 2);
    const target0 = pay();
    cell("C57", "base_relayer zero denominator/target panics in pay_for_relay", !denom0.ok && !target0.ok, `denom0_ok=${denom0.ok} denom0_tail=${denom0.logs.slice(-2).join(" | ")} target0_ok=${target0.ok} target0_tail=${target0.logs.slice(-2).join(" | ")}`);
  }

  writeFileSync("cells.json", JSON.stringify(results, null, 1));
  const fails = results.filter(r => r.result === "FAIL");
  console.log(`\nTOTAL ${results.length} cells, ${results.length - fails.length} PASS, ${fails.length} FAIL`);
  for (const f of fails) console.log("FAIL:", f.id, f.name, f.evidence);
}
main().catch(e => { console.error("HARNESS ERROR", e); process.exit(1); });
