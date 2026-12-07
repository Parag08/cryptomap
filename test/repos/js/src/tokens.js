'use strict';

const jwt = require('jsonwebtoken');
const { SignJWT } = require('jose');

function issue(privateKey, subject) {
  return jwt.sign({ sub: subject }, privateKey, { algorithm: 'RS256', expiresIn: '15m' });
}

function check(publicKey, token) {
  return jwt.verify(token, publicKey, { algorithms: ['RS256'] });
}

function internal(secret, subject) {
  return jwt.sign({ sub: subject }, secret, { algorithm: 'HS256' });
}

function deviceToken(privateKey, device) {
  return new SignJWT({ device }).setProtectedHeader({ alg: 'ES256' }).sign(privateKey);
}

module.exports = { issue, check, internal, deviceToken };
