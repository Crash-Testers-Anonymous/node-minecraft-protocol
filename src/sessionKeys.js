'use strict'

// 26.4+ login key exchange (net.minecraft.util.crypto in the 26.4 jar).
//
// The server sends its X25519 public key (X.509 DER) with a salt; the client answers with its own
// key and an HMAC-SHA256 "integrity digest" over both keys. Both sides derive, with HKDF-SHA256 over
// the X25519 shared secret:
//   a_to_b / b_to_a  AES-128 stream keys (A = server, B = client)
//   authenticate     HMAC key for the session-server serverId (base32hex of the first 25 bytes)
//   verify           HMAC key for the integrity digest
// The AES/CFB8 IVs come from java.util.Random seeded with Arrays.hashCode(integrity digest).

const crypto = require('crypto')

const SIDE_A = 'A' // server
const SIDE_B = 'B' // client
const SEPARATOR = Buffer.from([43]) // '+'
// SessionKeyExchange.SALT: three longs, big endian
const FIXED_SALT = Buffer.concat([
  longBE(3195254534265565831n),
  longBE(8302438179253405948n),
  longBE(6794457759077931664n)
])

// protodef reads an i64 as [high, low]
function toBigInt (value) {
  if (Array.isArray(value)) return (BigInt(value[0]) << 32n) | BigInt(value[1] >>> 0)
  return BigInt(value)
}

function longBE (value) {
  const b = Buffer.alloc(8)
  b.writeBigInt64BE(BigInt.asIntN(64, toBigInt(value)))
  return b
}

function intBE (value) {
  const b = Buffer.alloc(4)
  b.writeInt32BE(value)
  return b
}

function generateKeyPair () {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('x25519')
  return { publicKey, privateKey, publicKeyDer: publicKey.export({ type: 'spki', format: 'der' }) }
}

function publicKeyFromDer (der) {
  const key = crypto.createPublicKey({ key: der, format: 'der', type: 'spki' })
  if (key.asymmetricKeyType !== 'x25519') throw new Error(`Expected an X25519 key, got ${key.asymmetricKeyType}`)
  return key
}

// RFC 4648 "extended hex" alphabet, upper case, with padding (Apache Commons Base32 hex table)
function base32Hex (buffer) {
  const alphabet = '0123456789ABCDEFGHIJKLMNOPQRSTUV'
  let bits = 0
  let value = 0
  let out = ''
  for (const byte of buffer) {
    value = (value << 8) | byte
    bits += 8
    while (bits >= 5) {
      out += alphabet[(value >>> (bits - 5)) & 31]
      bits -= 5
    }
  }
  if (bits > 0) out += alphabet[(value << (5 - bits)) & 31]
  while (out.length % 8 !== 0) out += '='
  return out
}

// java.util.Arrays.hashCode(byte[])
function javaArrayHashCode (buffer) {
  let h = 1
  for (const byte of buffer) h = (Math.imul(31, h) + ((byte << 24) >> 24)) | 0
  return h
}

// java.util.Random(seed).nextBytes(n)
function javaRandom (seed) {
  const MULT = 0x5DEECE66Dn
  const MASK = (1n << 48n) - 1n
  let state = (BigInt(seed) ^ MULT) & MASK
  function next (bits) {
    state = (state * MULT + 0xBn) & MASK
    return Number(BigInt.asIntN(32, state >> BigInt(48 - bits)))
  }
  return {
    nextBytes (length) {
      const out = Buffer.alloc(length)
      for (let i = 0; i < length;) {
        for (let rnd = next(32), n = Math.min(length - i, 4); n-- > 0; rnd >>= 8) out[i++] = rnd & 0xff
      }
      return out
    }
  }
}

/**
 * @param {object} opts
 * @param {'A'|'B'} opts.side      own side: A is the server, B the client
 * @param {object} opts.ownKey     { privateKey, publicKeyDer } from generateKeyPair()
 * @param {string} opts.ownName
 * @param {Buffer} opts.peerKeyDer the peer's X.509 X25519 key
 * @param {string} opts.peerName
 * @param {number} opts.protocolVersion
 * @param {bigint} opts.salt
 * @param {boolean} opts.authenticationRequested
 */
function createSessionKeys ({ side, ownKey, ownName, peerKeyDer, peerName, protocolVersion, salt, authenticationRequested }) {
  if (!Number.isInteger(protocolVersion)) throw new Error(`protocolVersion must be an integer, got ${protocolVersion}`)
  if (typeof ownName !== 'string' || typeof peerName !== 'string') throw new Error('both peer names are required')
  const peerKey = publicKeyFromDer(peerKeyDer)
  const own = { name: ownName, der: ownKey.publicKeyDer }
  const peer = { name: peerName, der: Buffer.from(peerKeyDer) }
  const a = side === SIDE_A ? own : peer
  const b = side === SIDE_A ? peer : own

  const shared = crypto.diffieHellman({ privateKey: ownKey.privateKey, publicKey: peerKey })
  const hkdfSalt = Buffer.concat([longBE(salt), FIXED_SALT])
  const connectionParams = `a=${a.name};b=${b.name};protocol=${protocolVersion}`
  const authParams = `a=${a.name};b=${b.name}`
  const derive = (label, length) => Buffer.from(crypto.hkdfSync('sha256', shared, hkdfSalt, Buffer.from(label, 'utf8'), length))
  const aToB = derive('a_to_b;' + connectionParams, 16)
  const bToA = derive('b_to_a;' + connectionParams, 16)
  const authKey = derive('authenticate;' + authParams, 32)
  const verifyKey = derive('verify;' + authParams, 32)

  const integrity = crypto.createHmac('sha256', verifyKey)
  integrity.update(intBE(protocolVersion))
  integrity.update(SEPARATOR)
  integrity.update(longBE(salt))
  integrity.update(SEPARATOR)
  integrity.update(Buffer.from([authenticationRequested ? 1 : 2]))
  for (const p of [a, b]) {
    integrity.update(SEPARATOR)
    integrity.update(Buffer.from(p.name, 'utf8'))
    integrity.update(SEPARATOR)
    integrity.update(p.der)
  }
  const integrityDigest = integrity.digest()

  const auth = crypto.createHmac('sha256', authKey)
  auth.update(a.der)
  auth.update(SEPARATOR)
  auth.update(b.der)
  const authDigest = base32Hex(auth.digest().subarray(0, 25))

  const random = javaRandom(javaArrayHashCode(integrityDigest))
  const serverToClientIv = random.nextBytes(16)
  const clientToServerIv = random.nextBytes(16)

  const outbound = side === SIDE_A ? { key: aToB, iv: serverToClientIv } : { key: bToA, iv: clientToServerIv }
  const inbound = side === SIDE_A ? { key: bToA, iv: clientToServerIv } : { key: aToB, iv: serverToClientIv }
  return { integrityDigest, authDigest, outbound, inbound }
}

// ConnectionOptionsPacket flags
const OPTION_ENCRYPTION = 1
const OPTION_COMPRESSION = 2

module.exports = {
  SIDE_A,
  SIDE_B,
  OPTION_ENCRYPTION,
  OPTION_COMPRESSION,
  generateKeyPair,
  createSessionKeys,
  toBigInt,
  base32Hex,
  javaArrayHashCode,
  javaRandom
}
