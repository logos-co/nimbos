# nimbos
# Copyright (c) 2018-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

# All tests except scenarios, which as compiled separately for mainnet and minimal

import
  ./testutil,
  # Unit test
  ./networking/test_peer_pool,
  ./networking/test_logos_p2p,
  ./networking/test_discovery,
  ./networking/test_network_connection,
  ./networking/test_net_keys,
  ./test_api_handlers,
  ./test_conf,
  ./test_deployment_settings,
  ./test_era_schedule_yaml,
  ./test_fork_choice_lifecycle,
  ./test_node_state,
  ./test_poseidon_hasher,
  ./core/crypto/test_hashing,
  ./core/crypto/test_types,
  ./core/era/test_parameters,
  ./core/era/test_schedule,
  ./core/mantle/test_primitives,
  ./core/mantle/test_operations,
  ./core/mantle/test_proofs,
  ./core/mantle/test_tx_types,
  ./core/mantle/test_tx_bincode,
  ./core/mantle/test_tx_hashing,
  ./core/mantle/test_utxo,
  ./core/mantle/test_declaration_id,
  ./core/mantle/test_blend_activity,
  ./core/mantle/test_poc_verifier,
  ./core/mantle/test_tx_validation,
  ./core/test_block_types,
  ./core/test_block_bincode,
  ./core/test_block_validation,
  ./core/test_body_root,
  ./core/test_proposal_codec,
  ./core/test_mempool,
  ./core/test_utils,
  ./consensus/test_clock,
  ./consensus/test_local_tree,
  ./consensus/test_consensus_state,
  ./chain/test_genesis,
  ./chain/test_genesis_validation,
  ./chain/test_devnet_genesis_mantle_tx,
  ./chain/test_chain_wiring,
  ./chain/test_proposal,
  ./chain/test_uncle_selection,
  ./chain/test_block_processor,
  ./chain/test_orphan_pool,
  ./chain/test_chain_orphans,
  ./chain/test_uncle_validation,
  ./utils/test_hash_trie_map,
  ./utils/test_dynamic_merkle_tree,
  ./ledger/sdp/test_state,
  ./ledger/sdp/test_registry,
  ./ledger/sdp/test_blend_token,
  ./ledger/sdp/test_rewards,
  ./ledger/sdp/test_blend_rewards,
  ./ledger/sdp/ops/test_declare,
  ./ledger/sdp/ops/test_withdraw,
  ./ledger/sdp/ops/test_active,
  ./ledger/test_utxo_store,
  ./ledger/test_cryptarchia,
  ./ledger/test_ledger,
  ./ledger/test_gas,
  ./ledger/test_block_rewards,
  ./ledger/test_block_density,
  ./ledger/test_stake_inference,
  ./ledger/test_epoch_state,
  ./ledger/test_header_apply,
  ./ledger/test_channel_inscribe,
  ./ledger/test_channel_config,
  ./ledger/test_channel_deposit,
  ./ledger/test_channel_withdraw,
  ./ledger/test_channel_transfer,
  ./ledger/test_channel_round_robin,
  ./ledger/test_pol_verifier,
  ./ledger/test_poq_verifier,
  ./ledger/test_blend_difficulty,
  ./ledger/test_leader_claim,
  ./ledger/test_pow_state,
  ./ledger/test_pow_claim,
  ./ledger/test_block_tx_builder,
  ./logos_chain/sync/test_framing,
  ./logos_chain/sync/test_types,
  ./logos_chain/sync/test_ibd,
  ./logos_chain/sync/test_orphan_sync,
  ./zk/test_circuits,
  ./zk/test_pol,
  ./zk/test_poc,
  ./zk/test_poq,
  ./zk/test_pol_lottery,
  ./zk/test_zksign,
  ./zk/test_merkle_path,
  ./zk/test_wtns_helpers,
  ./zk/groth16/test_vk_json,
  ./zk/groth16/test_verifier,
  ./zk/groth16/test_snarkjs

when not defined(windows):
  # Proving is out of scope on Windows; `witness_gen` and `rapidsnark` are
  # stubs there and `Prover.new` reports `Unsupported`.
  import
    ./zk/test_witness_gen,
    ./zk/test_rapidsnark,
    ./zk/test_prover,
    ./zk/test_prover_interop,
    # Must stay after `test_prover` so `test_prover`'s 1-thread Taskpool check runs first.
    ./chain/test_block_proposer

summarizeLongTests("AllTests")

{.pop.}
