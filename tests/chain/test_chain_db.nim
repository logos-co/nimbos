# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option, this file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}
{.used.}

import
  results,
  ../../logos_chain/chain/chain_db,
  ../../logos_chain/core/types,
  ../db/mem_kvstore,
  ../testutil

suite "chain/chain_db":
  test "open refuses a store that holds the chain of a different genesis block":
    # Fails if a node can apply blocks on the store of a different chain.
    let
      kv = memKvStore()
      genesisId = blockId(testGenesisBlock().header)
      otherGenesisId = blockId(
        createGenesisBlock(testValidGenesisTx(chainId = "other")).header)
    check:
      ChainDb.open(kv, genesisId).isOk
      ChainDb.open(kv, genesisId).isOk
      ChainDb.open(kv, otherGenesisId).isErr

{.pop.}
