import { createHash, generateKeyPairSync, randomBytes, sign as cryptoSign } from 'node:crypto';
function cborHead(major, value) {
  const m = major << 5;
  if (value < 24) return Buffer.from([m | value]);
  if (value < 0x100) return Buffer.from([m | 24, value]);
  if (value < 0x10000) {
    const b = Buffer.alloc(3);
    b[0] = m | 25;
    b.writeUInt16BE(value, 1);
    return b;
  }
  const b = Buffer.alloc(5);
  b[0] = m | 26;
  b.writeUInt32BE(value, 1);
  return b;
}
function cborEncode(value) {
  if (typeof value === 'number') {
    if (!Number.isInteger(value)) throw new Error('CBOR helper only supports integers');
    if (value >= 0) return cborHead(0, value);
    return cborHead(1, -1 - value);
  }
  if (typeof value === 'string') {
    const bytes = Buffer.from(value, 'utf8');
    return Buffer.concat([cborHead(3, bytes.length), bytes]);
  }
  if (Buffer.isBuffer(value) || value instanceof Uint8Array) {
    const bytes = Buffer.from(value);
    return Buffer.concat([cborHead(2, bytes.length), bytes]);
  }
  if (Array.isArray(value)) {
    return Buffer.concat([cborHead(4, value.length), ...value.map(cborEncode)]);
  }
  if (value instanceof Map) {
    const parts = [cborHead(5, value.size)];
    for (const [k, v] of value.entries()) {
      parts.push(cborEncode(k), cborEncode(v));
    }
    return Buffer.concat(parts);
  }
  if (typeof value === 'object' && value !== null) {
    const entries = Object.entries(value);
    const parts = [cborHead(5, entries.length)];
    for (const [k, v] of entries) {
      parts.push(cborEncode(k), cborEncode(v));
    }
    return Buffer.concat(parts);
  }
  throw new Error('Unsupported CBOR value');
}
function sha256(data) {
  return createHash('sha256').update(data).digest();
}
function b64url(data) {
  return Buffer.from(data).toString('base64url');
}
/**
 * Minimal software WebAuthn authenticator (ES256, "none" attestation) used only in tests
 * to exercise the real @simplewebauthn/server verification path end to end.
 */
export class SoftAuthenticator {
  rpId;
  origin;
  credentialId;
  credentialIdB64;
  privateKey;
  cosePublicKey;
  constructor(rpId, origin) {
    this.rpId = rpId;
    this.origin = origin;
    const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    this.privateKey = privateKey;
    const jwk = publicKey.export({ format: 'jwk' });
    const x = Buffer.from(jwk.x, 'base64url');
    const y = Buffer.from(jwk.y, 'base64url');
    this.credentialId = randomBytes(32);
    this.credentialIdB64 = this.credentialId.toString('base64url');
    this.cosePublicKey = cborEncode(
      new Map([
        [1, 2], // kty: EC2
        [3, -7], // alg: ES256
        [-1, 1], // crv: P-256
        [-2, x],
        [-3, y],
      ]),
    );
  }
  clientData(type, challenge, origin = this.origin) {
    return Buffer.from(JSON.stringify({ type, challenge, origin, crossOrigin: false }), 'utf8');
  }
  rpIdHash() {
    return sha256(this.rpId);
  }
  registrationResponse(challenge, options = {}) {
    const clientData = this.clientData('webauthn.create', challenge, options.origin ?? this.origin);
    const flags = options.flags ?? 0x45; // UP | UV | AT
    const signCount = Buffer.alloc(4);
    const aaguid = Buffer.alloc(16);
    const credIdLen = Buffer.alloc(2);
    credIdLen.writeUInt16BE(this.credentialId.length, 0);
    const attestedCredentialData = Buffer.concat([
      aaguid,
      credIdLen,
      this.credentialId,
      this.cosePublicKey,
    ]);
    const attestationObject = cborEncode({
      fmt: 'none',
      attStmt: {},
      authData: Buffer.concat([
        this.rpIdHash(),
        Buffer.from([flags]),
        signCount,
        attestedCredentialData,
      ]),
    });
    return {
      id: this.credentialIdB64,
      rawId: this.credentialIdB64,
      type: 'public-key',
      response: {
        clientDataJSON: b64url(clientData),
        attestationObject: b64url(attestationObject),
        transports: ['internal'],
      },
      clientExtensionResults: {},
      authenticatorAttachment: 'platform',
    };
  }
  assertion(challenge, counter, options = {}) {
    const clientData = this.clientData('webauthn.get', challenge, options.origin ?? this.origin);
    const flags = options.flags ?? 0x05; // UP | UV
    const signCount = Buffer.alloc(4);
    signCount.writeUInt32BE(counter, 0);
    const authenticatorData = Buffer.concat([this.rpIdHash(), Buffer.from([flags]), signCount]);
    const signature = cryptoSign(
      'sha256',
      Buffer.concat([authenticatorData, sha256(clientData)]),
      this.privateKey,
    );
    return {
      id: this.credentialIdB64,
      rawId: this.credentialIdB64,
      type: 'public-key',
      response: {
        clientDataJSON: b64url(clientData),
        authenticatorData: b64url(authenticatorData),
        signature: b64url(signature),
        ...(options.userHandle !== undefined ? { userHandle: options.userHandle } : {}),
      },
      clientExtensionResults: {},
      authenticatorAttachment: 'platform',
    };
  }
}
