/**
 * PKI module — owns Vault interaction. NO OTHER module talks to Vault directly.
 * Per SDD §9.2: doctor private keys NEVER leave Vault. The transit engine
 * performs the signing; we receive only the signed payload.
 *
 * In dev (PKI_PROVIDER=local) we generate an in-memory RSA key per doctor and
 * keep it in Redis so the dev experience is end-to-end signable without Vault.
 * This is clearly marked NEVER USE IN PROD.
 */
import { pki, md, util, random } from 'node-forge';
import { redis } from '../config/redis.js';
import { env, isProd } from '../config/env.js';
import { logger } from '../config/logger.js';

export interface KeyMaterial {
  publicKeyPem: string;
  vaultKeyName: string;
}

export interface PkiProvider {
  issueDoctorKey(doctorId: string): Promise<KeyMaterial>;
  signPayload(vaultKeyName: string, payload: string): Promise<string>;
  verifyPayload(publicKeyPem: string, payload: string, signatureB64: string): Promise<boolean>;
  revokeKey(vaultKeyName: string): Promise<void>;
  isRevoked(vaultKeyName: string): Promise<boolean>;
}

// -----------------------------------------------------------------------------
// LOCAL (dev) — keys generated in-memory, kept in Redis. NOT for production.
// -----------------------------------------------------------------------------
const LocalPki: PkiProvider = {
  async issueDoctorKey(doctorId) {
    if (isProd) throw new Error('LocalPki must never run in production');
    // Faster key size for dev — bumped to 2048 in production via Vault.
    const keypair = pki.rsa.generateKeyPair({ bits: 2048, e: 0x10001 });
    const publicKeyPem = pki.publicKeyToPem(keypair.publicKey);
    const privateKeyPem = pki.privateKeyToPem(keypair.privateKey);
    const vaultKeyName = `dev-doctor-${doctorId}`;
    await redis.set(`pki:priv:${vaultKeyName}`, privateKeyPem); // dev-only secret-at-rest
    logger.warn({ vaultKeyName }, '[dev] local PKI key issued');
    return { publicKeyPem, vaultKeyName };
  },
  async signPayload(vaultKeyName, payload) {
    const privPem = await redis.get(`pki:priv:${vaultKeyName}`);
    if (!privPem) throw new Error(`Local PKI: key not found: ${vaultKeyName}`);
    const priv = pki.privateKeyFromPem(privPem);
    const hash = md.sha256.create();
    hash.update(payload, 'utf8');
    const sig = priv.sign(hash);
    return util.encode64(sig);
  },
  async verifyPayload(publicKeyPem, payload, signatureB64) {
    const pub = pki.publicKeyFromPem(publicKeyPem);
    const hash = md.sha256.create();
    hash.update(payload, 'utf8');
    try {
      return pub.verify(hash.digest().bytes(), util.decode64(signatureB64));
    } catch {
      return false;
    }
  },
  async revokeKey(vaultKeyName) {
    await redis.sadd('pki:crl', vaultKeyName);
  },
  async isRevoked(vaultKeyName) {
    return (await redis.sismember('pki:crl', vaultKeyName)) === 1;
  },
};

// -----------------------------------------------------------------------------
// VAULT (prod) — stub for real Vault transit integration.
// Wire @hashicorp/vault-client + transit/sign/<key_name> here.
// -----------------------------------------------------------------------------
const VaultPki: PkiProvider = {
  async issueDoctorKey() {
    throw new Error('Vault PKI not yet wired — set PKI_PROVIDER=local for dev');
  },
  async signPayload() {
    throw new Error('Vault PKI not yet wired');
  },
  async verifyPayload(publicKeyPem, payload, signatureB64) {
    // verification doesn't need Vault; it's a pure crypto op using the public key.
    return LocalPki.verifyPayload(publicKeyPem, payload, signatureB64);
  },
  async revokeKey() {
    throw new Error('Vault PKI not yet wired');
  },
  async isRevoked(vaultKeyName) {
    return LocalPki.isRevoked(vaultKeyName);
  },
};

export const pkiProvider: PkiProvider = env.PKI_PROVIDER === 'vault' ? VaultPki : LocalPki;

/** Generate a random nonce for prescription QR JWTs. */
export function randomNonce(bytes = 16): string {
  return util.encode64(random.getBytesSync(bytes));
}
