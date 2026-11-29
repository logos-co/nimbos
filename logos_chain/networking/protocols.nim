# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

## Mounts the libp2p application protocols of the network layer.
## Spec: https://github.com/logos-co/logos-lips/blob/435a6f183a92b871473d80a720b427f70cbf1b68/docs/blockchain/draft/p2p-network.md#peer-discovery

# The spec gives a fixed protocol name for each network. The caller gives the
# name here, because a deployment can set a different name.

{.push raises: [], gcsafe.}

import
  libp2p/[switch, peeraddrpolicy],
  libp2p/protocols/kademlia

export peeraddrpolicy

proc mountKadProtocol*(
    sw: Switch,
    codec: string,
    rng: Rng,
    addressPolicy: PeerAddressPolicy,
): KadDHT {.raises: [LPError].} =
  let
    config = KadDHTConfig.new(addressPolicy = addressPolicy)
    kad = KadDHT.new(sw, rng = rng, codec = codec, config = config)
  kad.codecs = @[codec]
  sw.mount(kad)
  kad

{.pop.}
