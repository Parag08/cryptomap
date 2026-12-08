// Annotated cases for rules/semgrep/js.yaml (Node's crypto, jsonwebtoken, jose).
const crypto = require('crypto');
const { createHash, generateKeyPairSync } = require('crypto');
const jwt = require('jsonwebtoken');
const jose = require('jose');

// ruleid: cryptomap.js.keygen-rsa
crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
// ruleid: cryptomap.js.keygen-rsa
crypto.generateKeyPair('rsa-pss', { modulusLength: 2048 }, () => {});
// ruleid: cryptomap.js.keygen-ec
generateKeyPairSync('ec', { namedCurve: 'P-256' });
// ruleid: cryptomap.js.keygen-ed25519
crypto.generateKeyPairSync('ed25519');
// ruleid: cryptomap.js.keygen-x25519
crypto.generateKeyPairSync('x25519');
// ruleid: cryptomap.js.keygen-dsa
crypto.generateKeyPairSync('dsa', { modulusLength: 2048 });
// ruleid: cryptomap.js.keygen-dh
crypto.generateKeyPairSync('dh', { group: 'modp14' });
// ok: cryptomap.js.keygen-rsa, cryptomap.js.keygen-ec
crypto.generateKeyPairSync('ml-kem-768');

// ruleid: cryptomap.js.rsa-encrypt
crypto.publicEncrypt(publicKey, Buffer.from('x'));
// ruleid: cryptomap.js.rsa-encrypt
crypto.privateDecrypt(privateKey, sealed);

// ruleid: cryptomap.js.sign-rsa
crypto.createSign('RSA-SHA256');
// ruleid: cryptomap.js.sign-ecdsa
crypto.createVerify('ecdsa-with-SHA256');
// ruleid: cryptomap.js.sign-key-dependent
crypto.createSign('SHA256');

// ruleid: cryptomap.js.ecdh-p256
crypto.createECDH('prime256v1');
// ruleid: cryptomap.js.ecdh-p384
crypto.createECDH('secp384r1');
// ruleid: cryptomap.js.ecdh-p521
crypto.createECDH('secp521r1');
// ruleid: cryptomap.js.ecdh-other-curve
crypto.createECDH('secp256k1');
// ruleid: cryptomap.js.dh
crypto.createDiffieHellman(2048);
// ruleid: cryptomap.js.dh
crypto.getDiffieHellman('modp14');

// ruleid: cryptomap.js.md5
crypto.createHash('md5');
// ruleid: cryptomap.js.sha1
createHash('sha1');
// ok: cryptomap.js.md5, cryptomap.js.sha1
crypto.createHash('sha256');

// ruleid: cryptomap.js.jwt-rsa
jwt.sign({ sub: '1' }, privateKey, { algorithm: 'RS256', expiresIn: '1h' });
// ruleid: cryptomap.js.jwt-ecdsa
jwt.sign({ sub: '1' }, privateKey, { algorithm: 'ES256' });
// ruleid: cryptomap.js.jwt-rsa
jwt.verify(token, publicKey, { algorithms: ['RS256'] });
// ok: cryptomap.js.jwt-rsa, cryptomap.js.jwt-ecdsa, cryptomap.js.jwt-eddsa
jwt.sign({ sub: '1' }, 'secret', { algorithm: 'HS256' });

// ruleid: cryptomap.js.jwt-rsa
new jose.SignJWT({ sub: '1' }).setProtectedHeader({ alg: 'PS256' });
// ruleid: cryptomap.js.jwt-eddsa
new jose.SignJWT({ sub: '1' }).setProtectedHeader({ alg: 'EdDSA' });
// ruleid: cryptomap.js.jwe-rsa
new jose.CompactEncrypt(data).setProtectedHeader({ alg: 'RSA-OAEP-256', enc: 'A256GCM' });
// ruleid: cryptomap.js.jwe-ecdh
new jose.CompactEncrypt(data).setProtectedHeader({ alg: 'ECDH-ES+A256KW', enc: 'A256GCM' });
// ok: cryptomap.js.jwe-rsa, cryptomap.js.jwe-ecdh, cryptomap.js.jwt-rsa
new jose.CompactEncrypt(data).setProtectedHeader({ alg: 'dir', enc: 'A256GCM' });
