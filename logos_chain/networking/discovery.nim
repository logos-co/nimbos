# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

## Logos Chain P2P peer discovery and Kademlia routing.
## Specs:
## - https://github.com/logos-co/logos-lips/blob/435a6f183a92b871473d80a720b427f70cbf1b68/docs/blockchain/draft/p2p-network.md#peer-discovery
## - https://github.com/logos-co/logos-lips/blob/435a6f183a92b871473d80a720b427f70cbf1b68/docs/blockchain/raw/p2p-network-bootstrapping.md
## - https://github.com/logos-co/logos-lips/blob/435a6f183a92b871473d80a720b427f70cbf1b68/docs/anoncomms/raw/extended-kad-disco.md

{.push raises: [], gcsafe.}

import
  std/[sets, sequtils],
  chronos, chronicles,
  libp2p/[switch, peeraddrpolicy],
  libp2p/protocols/kademlia,
  ./peer_pool,
  ./bootstrap_nodes

export bootstrap_nodes, peeraddrpolicy

const
  KadBootstrapHeartbeatPeriod* = 10.minutes
  KadDiscoveryLookupPeriod* = 60.seconds

when defined(local_testnet) or defined(unittest) or defined(test):
  const KadDiscoveryLoopPeriod* = 200.milliseconds
else:
  const KadDiscoveryLoopPeriod* = 5.seconds

type
  DiscoveredPeerAddr* = tuple[peerId: PeerId, addrs: seq[MultiAddress]]

proc mountKadProtocol*(
    sw: Switch,
    codec: string,
    rng: Rng,
    addressPolicy: PeerAddressPolicy,
): KadDHT {.raises: [LPError].} =
  # The spec gives a fixed protocol name for each network. The caller gives the
  # name here, because a deployment can set a different name.
  let
    config = KadDHTConfig.new(addressPolicy = addressPolicy)
    kad = KadDHT.new(sw, rng = rng, codec = codec, config = config)
  kad.codecs = @[codec]
  sw.mount(kad)
  kad

func hasRoutingPeers*(kad: KadDHT): bool =
  not isNil(kad) and kad.rtable.buckets.anyIt(it.peers.len > 0)

proc kadDiscoveryLookupWalk*(
    kad: KadDHT, rng: Rng
) {.async: (raises: [CancelledError]).} =
  if isNil(kad) or isNil(rng) or not kad.hasRoutingPeers():
    return
  let targetKey = Key.fromBytes(rng.generateBytes(32))
  debug "Kad discovery findNode lookup walk"
  discard await kad.findNode(targetKey)

iterator routingTablePeers(kad: KadDHT, sw: Switch): PeerId =
  ## Routing-table peers with a live ``AddressBook`` entry, without self.
  if not isNil(kad) and not isNil(sw):
    var seen: HashSet[PeerId]
    for bucket in kad.rtable.buckets:
      for nodeId in bucket.peers:
        let peerId = nodeId.toPeerId().valueOr:
          continue
        if peerId != sw.peerInfo.peerId and
            peerId in sw.peerStore[AddressBook] and
            not seen.containsOrIncl(peerId):
          yield peerId

proc collectKadDiscoveredPeers[T](
    kad: KadDHT,
    sw: Switch,
    peerPool: PeerPool[T, PeerId],
): seq[DiscoveredPeerAddr] =
  if isNil(peerPool):
    return @[]
  toSeq(routingTablePeers(kad, sw))
    .filterIt(not peerPool.hasPeer(it))
    .mapIt((peerId: it, addrs: sw.peerStore[AddressBook][it]))

proc discoveredPeers*(kad: KadDHT, sw: Switch): seq[PeerId] =
  ## Routing-table peers with a known address. Connected peers are included.
  toSeq(routingTablePeers(kad, sw))

proc enqueueKadDiscoveredPeers*[T](
    kad: KadDHT,
    sw: Switch,
    peerPool: PeerPool[T, PeerId],
    enqueueIfEligible: proc(
      peer: DiscoveredPeerAddr
    ): Future[bool].Raising([CancelledError])
      {.gcsafe, raises: [].},
): Future[(int, int)] {.async: (raises: [CancelledError]).} =
  let discoveredPeers = collectKadDiscoveredPeers(kad, sw, peerPool)
  var queued = 0
  for discovered in discoveredPeers:
    if await enqueueIfEligible(discovered):
      inc queued
  (discoveredPeers.len, queued)

type
  BootstrapDial = proc(
    b: PeerInfo
  ): Future[bool].Raising([CancelledError]) {.gcsafe, raises: [].}

proc kadBootstrap*(
    kad: KadDHT,
    bootstrapNodes: seq[PeerInfo],
    dialBootstrapPeer: BootstrapDial,
) {.async: (raises: [CancelledError]).} =
  if isNil(kad) or bootstrapNodes.len == 0:
    return

  debug "Starting Kad bootstrap", peers = bootstrapNodes.len

  kad.updatePeers(bootstrapNodes)

  var dialFuts = newSeqOfCap[Future[bool].Raising([CancelledError])](bootstrapNodes.len)
  for b in bootstrapNodes:
    debug "Dialing bootstrap peer", peerId = b.peerId, addrs = b.addrs
    dialFuts.add dialBootstrapPeer(b)

  try:
    await allFutures(dialFuts)
  except CancelledError as exc:
    for fut in dialFuts:
      if not isNil(fut) and not fut.finished():
        fut.cancelSoon()
    raise exc

  var connectedCount = 0
  for i, fut in dialFuts:
    let
      b = bootstrapNodes[i]
      dialSuccess =
        if fut.completed() and not fut.failed():
          try:
            fut.read()
          except FuturePendingError, CancelledError:
            false
        else:
          false

    if dialSuccess:
      inc connectedCount
      debug "Connected to bootstrap peer", peerId = b.peerId
    else:
      warn "Bootstrap peer not connected after dial attempt",
        peerId = b.peerId, addrs = b.addrs

  if connectedCount > 0:
    discard await kad.findNode(kad.rtable.selfId)

  info "Bootstrap lookup complete", connected = connectedCount

{.pop.}
