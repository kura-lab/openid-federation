import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import * as jose from 'jose';

const KEYS_FILE_PATH = path.join(os.tmpdir(), 'oidc-federation-demo-keys.json');

type Role = 'ta' | 'ia' | 'op' | 'rp';

interface StoredKeyBundle {
  privateJwk: jose.JWK;
  publicJwk: jose.JWK;
}

type StoredKeysMap = Record<Role, StoredKeyBundle>;

async function generateRoleBundle(kid: string): Promise<StoredKeyBundle> {
  const { publicKey, privateKey } = await jose.generateKeyPair('RS256', {
    extractable: true,
  });
  const privateJwk = await jose.exportJWK(privateKey);
  const publicJwk: jose.JWK = {
    ...(await jose.exportJWK(publicKey)),
    kid,
    use: 'sig',
    alg: 'RS256',
  };
  return { privateJwk, publicJwk };
}

async function loadOrCreateStoredKeys(): Promise<StoredKeysMap> {
  try {
    const raw = await fs.readFile(KEYS_FILE_PATH, 'utf8');
    return JSON.parse(raw) as StoredKeysMap;
  } catch {
    const created: StoredKeysMap = {
      ta: await generateRoleBundle('ta-key-1'),
      ia: await generateRoleBundle('ia-key-1'),
      op: await generateRoleBundle('op-key-1'),
      rp: await generateRoleBundle('rp-key-1'),
    };
    await fs.writeFile(KEYS_FILE_PATH, JSON.stringify(created, null, 2), {
      mode: 0o600,
    });
    return created;
  }
}

async function toRuntimeBundle(stored: StoredKeyBundle) {
  const privateKey = await jose.importJWK(stored.privateJwk, 'RS256');
  const publicKey = await jose.importJWK(stored.publicJwk, 'RS256');
  return {
    privateKey,
    publicKey,
    jwk: stored.publicJwk,
  };
}

const storedKeys = await loadOrCreateStoredKeys();

export const keys = {
  ta: await toRuntimeBundle(storedKeys.ta),
  ia: await toRuntimeBundle(storedKeys.ia),
  op: await toRuntimeBundle(storedKeys.op),
  rp: await toRuntimeBundle(storedKeys.rp),
};