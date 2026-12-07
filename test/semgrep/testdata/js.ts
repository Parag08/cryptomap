// Annotated cases for rules/semgrep/js.yaml (WebCrypto, in TypeScript).
async function keys(subtle: SubtleCrypto, raw: ArrayBuffer): Promise<void> {
  // ruleid: cryptomap.js.webcrypto-rsa-encrypt
  await subtle.generateKey({ name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['encrypt']);
  // ruleid: cryptomap.js.webcrypto-rsa-sign
  await subtle.generateKey({ name: 'RSA-PSS', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['sign']);
  // ruleid: cryptomap.js.webcrypto-rsa-sign
  await subtle.importKey('spki', raw, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
  // ruleid: cryptomap.js.webcrypto-ecdsa
  await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign']);
  // ruleid: cryptomap.js.webcrypto-ecdh
  await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-384' }, true, ['deriveKey']);
  // ruleid: cryptomap.js.webcrypto-ed25519
  await subtle.generateKey('Ed25519', true, ['sign']);
  // ruleid: cryptomap.js.webcrypto-x25519
  await subtle.generateKey({ name: 'X25519' }, true, ['deriveKey']);
  // ok: cryptomap.js.webcrypto-rsa-encrypt, cryptomap.js.webcrypto-ecdsa
  await subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt']);
  // ruleid: cryptomap.js.keygen-rsa
  const pair: unknown = require('crypto').generateKeyPairSync('rsa', { modulusLength: 3072 });
}
