'use strict'

const crypto = require('crypto')
const debug = require('debug')('minecraft-protocol')
const yggdrasil = require('yggdrasil')
const yggdrasilUtils = require('yggdrasil/src/utils')
const { concat } = require('../transforms/binaryStream')
const sessionKeys = require('../sessionKeys')

module.exports = function (client, options) {
  const yggdrasilServer = yggdrasil.server({ agent: options.agent, host: options.sessionServer || 'https://sessionserver.mojang.com' })
  client.once('encryption_begin', onEncryptionKeyRequest)

  function onEncryptionKeyRequest (packet) {
    const mcData = require('minecraft-data')(client.version)
    if (mcData.supportFeature('loginConnectionOptions')) return onKeyExchange(packet)
    crypto.randomBytes(16, gotSharedSecret)

    function gotSharedSecret (err, sharedSecret) {
      if (err) {
        debug(err)
        client.emit('error', err)
        client.end('encryptionSecretError')
        return
      }
      if (options.haveCredentials) {
        joinServerRequest(onJoinServerResponse)
      } else {
        if (packet.serverId !== '-') {
          debug('This server appears to be an online server and you are providing no password, the authentication will probably fail')
        }
        sendEncryptionKeyResponse()
      }

      function onJoinServerResponse (err) {
        if (err) {
          client.emit('error', err)
          client.end('encryptionLoginError')
        } else {
          sendEncryptionKeyResponse()
        }
      }

      function joinServerRequest (cb) {
        yggdrasilServer.join(options.accessToken, client.session.selectedProfile.id,
          packet.serverId, sharedSecret, packet.publicKey, cb)
      }

      function sendEncryptionKeyResponse () {
        const mcData = require('minecraft-data')(client.version)

        const pubKey = mcPubKeyToPem(packet.publicKey)
        const encryptedSharedSecretBuffer = crypto.publicEncrypt({ key: pubKey, padding: crypto.constants.RSA_PKCS1_PADDING }, sharedSecret)
        const encryptedVerifyTokenBuffer = crypto.publicEncrypt({ key: pubKey, padding: crypto.constants.RSA_PKCS1_PADDING }, packet.verifyToken)

        if (mcData.supportFeature('signatureEncryption')) {
          const salt = BigInt(Date.now())
          client.write('encryption_begin', {
            sharedSecret: encryptedSharedSecretBuffer,
            hasVerifyToken: client.profileKeys == null,
            crypto: client.profileKeys
              ? {
                  salt,
                  messageSignature: crypto.sign('sha256WithRSAEncryption',
                    concat('buffer', packet.verifyToken, 'i64', salt), client.profileKeys.private)
                }
              : {
                  verifyToken: encryptedVerifyTokenBuffer
                }
          })
        } else {
          client.write('encryption_begin', {
            sharedSecret: encryptedSharedSecretBuffer,
            verifyToken: encryptedVerifyTokenBuffer
          })
        }
        client.setEncryption(sharedSecret)
      }
    }
  }

  // 26.4+: X25519 key exchange. The server switches encryption on with apply_options once the
  // session server has confirmed the join; options_applied is the last plaintext packet.
  function onKeyExchange (packet) {
    let keys, response
    try {
      const ownKey = sessionKeys.generateKeyPair()
      keys = sessionKeys.createSessionKeys({
        side: sessionKeys.SIDE_B,
        ownKey,
        ownName: client.username,
        peerKeyDer: packet.publicKey,
        peerName: packet.serverId,
        protocolVersion: options.protocolVersion,
        salt: packet.salt,
        authenticationRequested: packet.shouldAuthenticate
      })
      client.once('apply_options', (applyPacket) => {
        client.write('options_applied', {})
        if (applyPacket.options & sessionKeys.OPTION_ENCRYPTION) client.setEncryption(null, keys)
        if ((applyPacket.options & sessionKeys.OPTION_COMPRESSION) && client.pendingCompressionThreshold != null) {
          client.compressionThreshold = client.pendingCompressionThreshold
        }
      })
      response = { publicKey: ownKey.publicKeyDer, signature: keys.integrityDigest }
    } catch (err) {
      debug(err)
      client.emit('error', err)
      client.end('encryptionSecretError')
      return
    }

    const sendKey = () => client.write('encryption_begin', response)
    if (options.haveCredentials && packet.shouldAuthenticate) {
      // the session server receives the keys' authentication digest as the serverId
      yggdrasilUtils.call(options.sessionServer || 'https://sessionserver.mojang.com', 'session/minecraft/join', {
        accessToken: options.accessToken,
        selectedProfile: client.session.selectedProfile.id,
        serverId: keys.authDigest
      }, options.agent).then(sendKey, (err) => {
        client.emit('error', err)
        client.end('encryptionLoginError')
      })
    } else {
      if (packet.shouldAuthenticate) {
        debug('This server appears to be an online server and you are providing no password, the authentication will probably fail')
      }
      sendKey()
    }
  }
}

function mcPubKeyToPem (mcPubKeyBuffer) {
  let pem = '-----BEGIN PUBLIC KEY-----\n'
  let base64PubKey = mcPubKeyBuffer.toString('base64')
  const maxLineLength = 64
  while (base64PubKey.length > 0) {
    pem += base64PubKey.substring(0, maxLineLength) + '\n'
    base64PubKey = base64PubKey.substring(maxLineLength)
  }
  pem += '-----END PUBLIC KEY-----\n'
  return pem
}
