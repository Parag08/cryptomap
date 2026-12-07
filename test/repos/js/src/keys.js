'use strict';

const crypto = require('crypto');

function newSigningKey() {
  return crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
}

function newDeviceKey() {
  return crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
}

function sign(privateKey, body) {
  return crypto.createSign('RSA-SHA256').update(body).sign(privateKey);
}

function handshake() {
  const ecdh = crypto.createECDH('prime256v1');
  ecdh.generateKeys();
  return ecdh;
}

function seal(publicKey, dataKey) {
  return crypto.publicEncrypt(publicKey, dataKey);
}

function etag(body) {
  return crypto.createHash('md5').update(body).digest('hex');
}

function contentHash(body) {
  return crypto.createHash('sha256').update(body).digest('hex');
}

module.exports = { newSigningKey, newDeviceKey, sign, handshake, seal, etag, contentHash };
