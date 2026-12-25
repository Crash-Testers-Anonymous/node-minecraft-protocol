/* eslint-env mocha */
'use strict'

// 26.4 login key exchange. The vector below was produced by the 26.4 server jar's own
// net.minecraft.util.crypto classes (SessionKeyExchange, SessionKeys, StreamCryptoUtils.IVGenerator)
// for client name OnlineBot, protocol 778, salt -1234567890123 and authentication requested.
const assert = require('assert')
const crypto = require('crypto')
const sessionKeys = require('../src/sessionKeys')

const vector = {
  serverPub: '302a300506032b656e032100a6bda9a22fc0f03070e7a87a91ac8ac96bfd0f4a553a4a50081d3969d5b9a10a',
  serverPriv: '302e020100300506032b656e0422042011740f50a10bb84f863f1fc9d886efdd1a098a5244b6a079f49b60319a961b3d',
  clientPub: '302a300506032b656e032100cd997e3defcd140eece6b3ab34cffbb006d067ec0185d0eede34fcc0de9fb449',
  clientPriv: '302e020100300506032b656e0422042062fa71fed6731d0db425d2dbfd3e519bb6fd6ccb6ef8979426f9b2234283893f',
  integrity: '9c9b9588113fda7be358728e31095aa86c9a4163ea960cb3fa11e4ab2ce35389',
  integrityClientSide: '9c9b9588113fda7be358728e31095aa86c9a4163ea960cb3fa11e4ab2ce35389',
  auth: 'HV15LKUTLGISBE71OOMA3C0KSAV0J7BFS5KVK7D9',
  aToB: '8fa068f6cb1490ef1ba3ceab307457c2',
  bToA: 'e470638156928706fb209368799c32a3',
  ivS2C: 'edb054941141f8d1f00980a89d75780c',
  ivC2S: '141a250f0e928bdbfb8f5775e2b57a3e'
}

describe('sessionKeys (26.4 login key exchange)', () => {
  const priv = (hex) => crypto.createPrivateKey({ key: Buffer.from(hex, 'hex'), format: 'der', type: 'pkcs8' })
  const common = { protocolVersion: 778, salt: [-288, -1912276171], authenticationRequested: true } // the i64 salt as protodef reads it
  const client = sessionKeys.createSessionKeys({
    side: sessionKeys.SIDE_B,
    ownKey: { privateKey: priv(vector.clientPriv), publicKeyDer: Buffer.from(vector.clientPub, 'hex') },
    ownName: 'OnlineBot',
    peerKeyDer: Buffer.from(vector.serverPub, 'hex'),
    peerName: 'server',
    ...common
  })
  const server = sessionKeys.createSessionKeys({
    side: sessionKeys.SIDE_A,
    ownKey: { privateKey: priv(vector.serverPriv), publicKeyDer: Buffer.from(vector.serverPub, 'hex') },
    ownName: 'server',
    peerKeyDer: Buffer.from(vector.clientPub, 'hex'),
    peerName: 'OnlineBot',
    ...common
  })

  it('computes the vanilla integrity digest on both sides', () => {
    assert.strictEqual(client.integrityDigest.toString('hex'), vector.integrity)
    assert.strictEqual(server.integrityDigest.toString('hex'), vector.integrity)
  })
  it('computes the session-server serverId', () => {
    assert.strictEqual(client.authDigest, vector.auth)
    assert.strictEqual(server.authDigest, vector.auth)
  })
  it('derives the stream keys and IVs per direction', () => {
    assert.strictEqual(client.outbound.key.toString('hex'), vector.bToA)
    assert.strictEqual(client.inbound.key.toString('hex'), vector.aToB)
    assert.strictEqual(client.outbound.iv.toString('hex'), vector.ivC2S)
    assert.strictEqual(client.inbound.iv.toString('hex'), vector.ivS2C)
    assert.deepStrictEqual(server.outbound, client.inbound)
    assert.deepStrictEqual(server.inbound, client.outbound)
  })
})
