const states = require('../states')

module.exports = function (client, options) {
  client.once('compress', onCompressionRequest)
  client.on('set_compression', onCompressionRequest)

  function onCompressionRequest (packet) {
    const mcData = require('minecraft-data')(client.version)
    if (client.state === states.LOGIN && mcData.supportFeature('loginConnectionOptions')) {
      // 26.4+: the threshold only takes effect once success/apply_options switch compression on
      client.pendingCompressionThreshold = packet.threshold
      return
    }
    client.compressionThreshold = packet.threshold
  }
  // TODO: refactor with transforms/compression.js -- enable it here
}
