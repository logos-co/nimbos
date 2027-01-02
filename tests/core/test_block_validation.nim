# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option, this file may not be copied, modified, or distributed except according to these terms.

{.push raises: [], gcsafe.}
{.used.}

import
  std/[algorithm, sequtils],
  results,
  libp2p/crypto/ed25519/ed25519,
  ../../logos_chain/chain/chain,
  ../../logos_chain/core/types,
  ../../logos_chain/core/mantle/[opcodes, operations, proofs, tx_hashing, tx_types],
  ../../logos_chain/ledger/ledger,
  ../../logos_chain/mempool,
  ../../logos_chain/zk/poc,
  ./mantle/test_helpers,
  ../logos_chain/sync/helpers,
  ../testutil
from ../../logos_chain/core/mantle/primitives import SlotNumber
from ../ledger/test_helpers import
  testEras, testErasWith, twoErasWith, testLedgerConfig,
  testGenesisLedgerState

func admitWithTopology(
    blk: Block,
    cs: ConsensusState,
    ledger: Ledger[BlockId],
): Result[tuple[admittedBlk: AdmittedBlock, isOrphan: bool], BlockApplyError] =
  let
    status = ?checkTopology(blk.header, cs, ledger)
    admittedBlk = admitBlock(blk, ledger.config.eras).valueOr:
      return err(toBlockApplyError(error))
  ok((admittedBlk: admittedBlk, isOrphan: status == TopologyStatus.Orphan))

proc validate(genesis: ValidBlock, blk: Block): Result[ValidBlock, BlockValidationError] =
  let
    cs = ConsensusState.init(genesis.header, securityParam = 1'u64, densitySlotWindow = 100'u64, forkChoiceRule = ForkChoiceRule.Online)
    state = testGenesisLedgerState()
    ledger = Ledger[BlockId].init(
      blockId(genesis.header), state, testLedgerConfig, mockVerifyLeaderProof
    )
    (admittedBlk, isOrphan) = admitWithTopology(blk, cs, ledger).valueOr:
      case error.kind
      of BlockApplyErrorKind.UnviableFork:
        return err(BlockValidationError(kind: BlockValidationErrorKind.UnviableFork))
      else:
        return err(BlockValidationError(kind: BlockValidationErrorKind.InvalidBlockStructure))
  if isOrphan:
    return err(BlockValidationError(kind: BlockValidationErrorKind.UnviableFork))
  discard ?validatePol(admittedBlk, ledger)
  validateStatelessTransactions(admittedBlk, nil, testLedgerConfig.eras)

proc treeWithLib(genesis: ValidBlock): tuple[cs: ConsensusState, b1, b2: ValidBlock] =
  ## ConsensusState with security parameter 1 holding genesis, b1, b2, b3; the LIB is b2.
  let
    cs = ConsensusState.init(genesis.header, securityParam = 1'u64, densitySlotWindow = 100'u64, forkChoiceRule = ForkChoiceRule.Online)
    b1 = mkChildValidBlock(genesis.header, blockId(genesis.header), SlotNumber(1))
    b2 = mkChildValidBlock(b1.header, blockId(b1.header), SlotNumber(2))
    b3 = mkChildValidBlock(b2.header, blockId(b2.header), SlotNumber(3))
  for blk in [b1, b2, b3]:
    check cs.addHeaderAndTryUpdateTip(blk.header, blockId(blk.header))
    discard cs.tryUpdateLib()
  check cs.latestImmutable.id == blockId(b2.header)
  (cs, b1, b2)

func sampleUncle(value: byte): SignedHeader =
  # Arbitrary bytes: only the commitment to an entry is checked, not the entry.
  var
    h: Header
    sig: Ed25519Signature
  h.bedrockVersion = ExpectedBedrockVersion
  h.parentBlock.fill(value)
  h.bodyRoot.fill(value)
  sig.data.fill(value)
  SignedHeader(header: h, signature: sig)

suite "core/block_validation":
  test "accepts a structurally valid block":
    let
      sm = minimalHashedSignedTx()
      genesis = testGenesisBlock()
      b1 = childBlock(genesis.header, blockId(genesis.header), SlotNumber(1), [sm])
    check validate(genesis, b1).isOk

  test "rejects wrong bedrock version":
    let
      sm = minimalHashedSignedTx()
      genesis = testGenesisBlock()
    var b1 = childBlock(genesis.header, blockId(genesis.header), SlotNumber(1), [sm])
    b1.header.bedrockVersion = 99'u8
    check validate(genesis, b1).isErr

  test "rejects a body root that disagrees with the transactions":
    let
      sm = minimalHashedSignedTx()
      genesis = testGenesisBlock()
    var b1 = childBlock(genesis.header, blockId(genesis.header), SlotNumber(1), [sm])
    b1.header.bodyRoot[0] = b1.header.bodyRoot[0] xor 0xff'u8
    check validate(genesis, b1).isErr

  test "accepts a block whose body root commits to two uncles":
    let
      sm = minimalHashedSignedTx()
      genesis = testGenesisBlock()
      uncles = [sampleUncle(0x11'u8), sampleUncle(0x22'u8)]
      b1 = childBlock(genesis.header, blockId(genesis.header), SlotNumber(1), [sm], uncles)
    check validate(genesis, b1).isOk

  test "rejects a block whose body root ignores its uncles":
    let
      sm = minimalHashedSignedTx()
      genesis = testGenesisBlock()
    var b1 = childBlock(genesis.header, blockId(genesis.header), SlotNumber(1), [sm])
    b1.uncleHeaders = UncleHeaders(@[sampleUncle(0x11'u8), sampleUncle(0x22'u8)])
    check validate(genesis, b1).isErr

  test "rejects a transaction with mismatched ops and opProofs counts":
    let
      badProof = OpProof(kind: opfTransfer, transferProof: default(ZkSigProof))
      badHtx = mkTransferTx(@[], @[], opProofs = @[badProof, badProof])
      genesis = testGenesisBlock()
      b1 = childBlock(genesis.header, blockId(genesis.header), SlotNumber(1), [badHtx])
    check validate(genesis, b1).isErr

  test "rejects a transaction with unsupported opcode":
    var badOp = createTransferOp(TransferPayload(inputs: Inputs(noteIds: @[]), outputs: Outputs(notes: @[])))
    badOp.opcode = cast[Opcode](0xff'u8)
    let
      badHtx = mkHashedTx(@[badOp], @[OpProof(kind: opfTransfer, transferProof: default(ZkSigProof))])
      genesis = testGenesisBlock()
      b1 = childBlock(genesis.header, blockId(genesis.header), SlotNumber(1), [badHtx])
    check validate(genesis, b1).isErr

  test "rejects a transaction with opcode mismatching payload":
    var badOp = createTransferOp(TransferPayload(inputs: Inputs(noteIds: @[]), outputs: Outputs(notes: @[])))
    badOp.opcode = OpChannelInscribe
    let
      badHtx = mkHashedTx(@[badOp], @[OpProof(kind: opfTransfer, transferProof: default(ZkSigProof))])
      genesis = testGenesisBlock()
      b1 = childBlock(genesis.header, blockId(genesis.header), SlotNumber(1), [badHtx])
    check validate(genesis, b1).isErr

  test "rejects a transaction with proof kind mismatching opcode":
    let
      badProof = OpProof(kind: opfChannelInscribe, ed25519SigProof: default(Ed25519SigProof))
      badHtx = mkTransferTx(@[], @[], opProofs = @[badProof])
      genesis = testGenesisBlock()
      b1 = childBlock(genesis.header, blockId(genesis.header), SlotNumber(1), [badHtx])
    check validate(genesis, b1).isErr

suite "core/block_validation — limits of the era record":
  test "admitBlock rejects a block with 3 uncles when max_uncles is 2":
    # Fails on a fixed limit of 4 uncles: the body root commits to each list.
    let
      eras = testErasWith:
        record.cryptarchia.maxUncles = 2
      sm = minimalHashedSignedTx()
      genesis = testGenesisBlock()
      gid = blockId(genesis.header)
      uncles = [sampleUncle(0x11'u8), sampleUncle(0x22'u8), sampleUncle(0x33'u8)]
      atLimit = childBlock(
        genesis.header, gid, SlotNumber(1), [sm], uncles.toOpenArray(0, 1))
      above = childBlock(genesis.header, gid, SlotNumber(1), [sm], uncles)
    check:
      admitBlock(atLimit, eras).isOk
      admitBlock(above, eras).error.kind ==
        BlockValidationErrorKind.InvalidBlockStructure

  test "admitBlock rejects a block with one transaction more than max_transactions":
    # Fails on a fixed limit of 1024 transactions.
    let
      eras = testErasWith:
        record.cryptarchia.maxTransactions = 3
      genesis = testGenesisBlock()
      gid = blockId(genesis.header)
      tx = minimalHashedSignedTx()
      atLimit = childBlock(genesis.header, gid, SlotNumber(1), newSeqWith(3, tx))
      above = childBlock(genesis.header, gid, SlotNumber(1), newSeqWith(4, tx))
    check:
      admitBlock(atLimit, eras).isOk
      admitBlock(above, eras).error.kind ==
        BlockValidationErrorKind.InvalidBlockStructure

  test "admitBlock rejects a block with one byte more than max_transactions_size":
    # Fails on a fixed limit of 2 MiB. Only the encoded transactions count.
    # The header and the signature of the block do not.
    let
      eras = testErasWith:
        record.cryptarchia.maxTransactionsSize = 4096
      genesis = testGenesisBlock()
      gid = blockId(genesis.header)
      atLimit = childBlock(genesis.header, gid, SlotNumber(1), [mkSizedTx(4096)])
      above = childBlock(genesis.header, gid, SlotNumber(1), [mkSizedTx(4097)])
    check:
      admitBlock(atLimit, eras).isOk
      admitBlock(above, eras).error.kind ==
        BlockValidationErrorKind.InvalidBlockStructure

  test "admitProposal rejects more references than max_transactions before it reads the mempool":
    # The mempool holds none of the transactions. A lookup gives
    # `UnresolvedReference`. Thus, `InvalidStructure` shows that no lookup ran.
    let
      eras = testErasWith:
        record.cryptarchia.maxTransactions = 1
      genesis = testGenesisBlock()
      proposal = childProposal(
        genesis.header, blockId(genesis.header), SlotNumber(1),
        [mkValidTxWithOps(1, 1), mkValidTxWithOps(1, 2)])
    check admitProposal(proposal, Mempool.init(testEras()), eras).error ==
      ProposalValidationError.InvalidStructure

  test "admitProposal accepts as many references as max_transactions":
    let
      eras = testErasWith:
        record.cryptarchia.maxTransactions = 1
      genesis = testGenesisBlock()
      tx = mkValidTxWithOps(1, 1)
      proposal = childProposal(
        genesis.header, blockId(genesis.header), SlotNumber(1), [tx])
      mempool = Mempool.init(eras)
    check:
      mempool.addAt(tx, SlotNumber(0))
      admitProposal(proposal, mempool, eras).isOk

  test "admitBlock refuses 1 uncle when max_uncles is 0":
    let
      eras = testErasWith:
        record.cryptarchia.maxUncles = 0
      genesis = testGenesisBlock()
      gid = blockId(genesis.header)
      sm = minimalHashedSignedTx()
      none = childBlock(genesis.header, gid, SlotNumber(1), [sm])
      one = childBlock(
        genesis.header, gid, SlotNumber(1), [sm], [sampleUncle(0x11'u8)])
    check:
      admitBlock(none, eras).isOk
      admitBlock(one, eras).error.kind ==
        BlockValidationErrorKind.InvalidBlockStructure

suite "core/block_validation — the era of the slot of the block":
  # Era 1 starts at slot 200. A read of the record of era 0 for each slot
  # fails these tests.
  test "admitBlock applies max_uncles of the era of the slot":
    let
      eras = twoErasWith:
        record.cryptarchia.maxUncles = 2
      genesis = testGenesisBlock()
      gid = blockId(genesis.header)
      sm = minimalHashedSignedTx()
      uncles = [sampleUncle(0x11'u8), sampleUncle(0x22'u8), sampleUncle(0x33'u8)]
      inEra0 = childBlock(genesis.header, gid, SlotNumber(199), [sm], uncles)
      inEra1 = childBlock(genesis.header, gid, SlotNumber(200), [sm], uncles)
    check:
      admitBlock(inEra0, eras).isOk
      admitBlock(inEra1, eras).error.kind ==
        BlockValidationErrorKind.InvalidBlockStructure

  test "admitProposal applies max_transactions of the era of the slot":
    # The mempool holds none of the transactions. `UnresolvedReference` shows
    # that the count was within the limit.
    let
      eras = twoErasWith:
        record.cryptarchia.maxTransactions = 1
      genesis = testGenesisBlock()
      gid = blockId(genesis.header)
      txs = [mkValidTxWithOps(1, 1), mkValidTxWithOps(1, 2)]
      inEra0 = childProposal(genesis.header, gid, SlotNumber(199), txs)
      inEra1 = childProposal(genesis.header, gid, SlotNumber(200), txs)
    check:
      admitProposal(inEra0, Mempool.init(eras), eras).error ==
        ProposalValidationError.UnresolvedReference
      admitProposal(inEra1, Mempool.init(eras), eras).error ==
        ProposalValidationError.InvalidStructure

  test "validateStatelessTransactions applies the operation data limit of the era of the block to a known transaction":
    # `max_transactions_size` of 4096 bytes gives a limit of 3584 bytes in
    # era 1. The mempool admitted the transaction under era 0.
    let
      eras = twoErasWith:
        record.cryptarchia.maxTransactionsSize = 4096
      genesis = testGenesisBlock()
      gid = blockId(genesis.header)
      tx = createValidTxForTest(mkInscriptionTx(3585))
      mempool = Mempool.init(eras)
      blockInEra0 = childBlock(genesis.header, gid, SlotNumber(199), [tx.hashed])
      blockInEra1 = childBlock(genesis.header, gid, SlotNumber(200), [tx.hashed])
      proposalInEra1 = childProposal(genesis.header, gid, SlotNumber(200), [tx])
    check mempool.addAt(tx, SlotNumber(1))
    let
      fromBlock0 = validateStatelessTransactions(
        admitBlock(blockInEra0, eras).get, mempool, eras)
      fromBlock1 = validateStatelessTransactions(
        admitBlock(blockInEra1, eras).get, mempool, eras)
      fromProposal1 = validateStatelessTransactions(
        admitProposal(proposalInEra1, mempool, eras).get, mempool, eras)
    check:
      fromBlock0.isOk
      fromBlock1.error.statelessError ==
        StatelessLedgerError.OperationDataExceeded
      fromProposal1.error.statelessError ==
        StatelessLedgerError.OperationDataExceeded

  test "admitProposal rejects a proposal with 3 uncles when max_uncles is 2":
    # Fails on a fixed limit of 4 uncles: the body root commits to the list.
    let
      eras = testErasWith:
        record.cryptarchia.maxUncles = 2
      genesis = testGenesisBlock()
      gid = blockId(genesis.header)
      uncles = [sampleUncle(0x11'u8), sampleUncle(0x22'u8), sampleUncle(0x33'u8)]
      atLimit = childProposal(
        genesis.header, gid, SlotNumber(1), [], uncles.toOpenArray(0, 1))
      above = childProposal(genesis.header, gid, SlotNumber(1), [], uncles)
    check:
      admitProposal(atLimit, Mempool.init(testEras()), eras).isOk
      admitProposal(above, Mempool.init(testEras()), eras).error ==
        ProposalValidationError.InvalidStructure

suite "core/block_validation — multi-tier evaluation order":
  test "Tier 2: header signature failure short-circuits with InvalidBlockStructure":
    let
      genesis = testGenesisBlock()
      badTx = SignedMantleTx(
        tx: MantleTx(ops: @[createTransferOp(TransferPayload(
          inputs: Inputs(noteIds: @[]),
          outputs: Outputs(notes: @[Note(value: 0, zkPublicKey: default(ZkPublicKey))]),
        ))]),
        opProofs: @[OpProof(kind: opfTransfer, transferProof: DefaultZkSignature)],
      )
      badHtx = createHashedSignedMantleTx(badTx).get
    var blk = childBlock(genesis.header, blockId(genesis.header), SlotNumber(1), [badHtx])
    # Corrupt block header signature
    blk.signature.data[0] = blk.signature.data[0] xor 0xff'u8
    let res = validate(genesis, blk)
    check:
      res.isErr
      res.error.kind == BlockValidationErrorKind.InvalidBlockStructure

  test "Tier 3: stateless validation rejects malformed non-ZK tx with empty inputs":
    let
      badLightTx = SignedMantleTx(
        tx: MantleTx(ops: @[createTransferOp(TransferPayload(
          inputs: Inputs(noteIds: @[]),
          outputs: Outputs(notes: @[]),
        ))]),
        opProofs: @[OpProof(kind: opfTransfer, transferProof: DefaultZkSignature)],
      )
      badLightHtx = createHashedSignedMantleTx(badLightTx).get
      validLightTx = minimalHashedSignedTx()
      genesis = testGenesisBlock()
      blk = childBlock(genesis.header, blockId(genesis.header), SlotNumber(1), [validLightTx, badLightHtx])
      res = validate(genesis, blk)
    check:
      res.isErr
      res.error.kind == BlockValidationErrorKind.StatelessTxRejected
      res.error.statelessError == StatelessLedgerError.EmptyInputs

  test "Tier 0: rejects block with default zero signature":
    let
      genesis = testGenesisBlock()
      sm = minimalHashedSignedTx()
    var blk = childBlock(genesis.header, blockId(genesis.header), SlotNumber(1), [sm])
    blk.signature = DefaultEd25519Signature
    let res = validate(genesis, blk)
    check:
      res.isErr
      res.error.kind == BlockValidationErrorKind.InvalidBlockStructure

  test "Tier 1: rejects block with unknown parent":
    let
      genesis = testGenesisBlock()
      sm = minimalHashedSignedTx()
      missingParentId = default(BlockId)
      blk = childBlock(genesis.header, missingParentId, SlotNumber(1), [sm])
      res = validate(genesis, blk)
    check:
      res.isErr
      res.error.kind == BlockValidationErrorKind.UnviableFork

  test "Tier 1: rejects block with non-advancing slot (slot <= parent.slot)":
    let
      genesis = testGenesisBlock()
      sm = minimalHashedSignedTx()
      # Genesis is slot 0; a child at slot 0 does not advance
      blk = childBlock(genesis.header, blockId(genesis.header), SlotNumber(0), [sm])
      res = validate(genesis, blk)
    check:
      res.isErr
      res.error.kind == BlockValidationErrorKind.InvalidBlockStructure

  test "Tier 1: rejects a block extending an ancestor below the LIB":
    let
      genesis = testGenesisBlock()
      (cs, b1, _) = treeWithLib(genesis)
      ledger = Ledger[BlockId].init(
        blockId(genesis.header), default(LedgerState), default(LedgerConfig))
      # b1 is below the LIB with no ledger state, but the tree still holds it.
      sm = minimalHashedSignedTx()
      blk = childBlock(b1.header, blockId(b1.header), SlotNumber(4), [sm])
      res = admitWithTopology(blk, cs, ledger)
    check:
      res.isErr
      res.error.kind == BlockApplyErrorKind.UnviableFork

  test "Tier 1: unviable fork is rejected with UnviableFork before signature verification":
    let
      genesis = testGenesisBlock()
      (cs, b1, _) = treeWithLib(genesis)
      ledger = Ledger[BlockId].init(
        blockId(genesis.header), default(LedgerState), default(LedgerConfig))
      sm = minimalHashedSignedTx()
      blk = childBlock(b1.header, blockId(b1.header), SlotNumber(4), [sm])
    var corruptBlk = blk
    corruptBlk.signature = testTxKeyPair.seckey.sign(default(Hash32))
    let res = admitWithTopology(corruptBlk, cs, ledger)
    check:
      res.isErr
      res.error.kind == BlockApplyErrorKind.UnviableFork

  test "Tier 1: accepts a child of the LIB":
    let
      genesis = testGenesisBlock()
      (cs, _, b2) = treeWithLib(genesis)
      sm = minimalHashedSignedTx()
      blk = childBlock(b2.header, blockId(b2.header), SlotNumber(4), [sm])
      state = testGenesisLedgerState()
    var ledger = Ledger[BlockId].init(
      blockId(genesis.header), state, testLedgerConfig, mockVerifyLeaderProof)
    ledger.commitUpdate(blockId(b2.header), state)
    check admitWithTopology(blk, cs, ledger).isOk

  test "Tier 0: rejects block with empty leader key":
    let
      genesis = testGenesisBlock()
      sm = minimalHashedSignedTx()
    var blk = childBlock(genesis.header, blockId(genesis.header), SlotNumber(1), [sm])
    blk.header.proofOfLeadership.leaderKey = DefaultEd25519PublicKey
    let res = validate(genesis, blk)
    check:
      res.isErr
      res.error.kind == BlockValidationErrorKind.InvalidBlockStructure

  test "Tier 3: rejects transaction with duplicate input noteIds (double spend)":
    let
      note = mkUtxo(value = 100, pkSeed = 1)
      badTx = mkTransferTx(@[note.id, note.id], @[mkNote(100, pkSeed = 2)])
      genesis = testGenesisBlock()
      blk = childBlock(genesis.header, blockId(genesis.header), SlotNumber(1), [badTx])
      res = validate(genesis, blk)
    check:
      res.isErr
      res.error.kind == BlockValidationErrorKind.StatelessTxRejected
      res.error.statelessError == StatelessLedgerError.DoubleSpend

  test "Tier 3: Pass 2 rejects heavy ZK transaction with invalid proof after light txs pass":
    let
      validLightTx = minimalHashedSignedTx()
      genesis = testGenesisBlock()
      claimTx = SignedMantleTx(
        tx: MantleTx(ops: @[createLeaderClaimOp(LeaderClaimPayload(
          rewardsRoot: default(RewardsRoot),
        ))]),
        opProofs: @[OpProof(kind: opfLeaderClaim, proofOfClaimProof: default(ProofOfClaimProof))],
      )
      claimHtx = createHashedSignedMantleTx(claimTx).get
      blk = childBlock(genesis.header, blockId(genesis.header), SlotNumber(1), [validLightTx, claimHtx])
      res = validate(genesis, blk)
    check:
      res.isErr
      res.error.kind == BlockValidationErrorKind.StatelessTxRejected
      res.error.statelessError in {StatelessLedgerError.InvalidProof, StatelessLedgerError.VerifierNotInitialised}

  test "Tier 3: PoL verification failure rejects block before stateless tx validation":
    proc failingPolVerifier(
        proof: ProofOfLeadership, public: LeaderPublic
    ): Result[bool, PolLoadError] =
      ok(false)

    let
      # A transaction that would fail stateless validation (duplicate inputs)
      note = mkUtxo(value = 100, pkSeed = 1)
      badTx = mkTransferTx(@[note.id, note.id], @[mkNote(100, pkSeed = 2)])
      genesis = testGenesisBlock()
      gid = blockId(genesis.header)
      blk = childBlock(genesis.header, gid, SlotNumber(1), [badTx])
    var chain = initTestChain(genesis, verifier = failingPolVerifier)
    # Fails with StatelessTxRejected if the transactions are checked first.
    # `ledgerError` is private, so the error string pins the PoL failure.
    check $chain.tryApplyBlock(blk).error == "ledger: InvalidProofOfLeadership"

  test "Tier 3: consensus proof mismatch rejects block even if hash exists in mempool (D1)":
    let
      validLightTx = minimalValidSignedTx()
      genesis = testGenesisBlock()
      gid = blockId(genesis.header)
      cs = ConsensusState.init(genesis.header, securityParam = 1'u64, densitySlotWindow = 100'u64, forkChoiceRule = ForkChoiceRule.Online)
      state = testGenesisLedgerState()
      ledger = Ledger[BlockId].init(gid, state, testLedgerConfig, mockVerifyLeaderProof)
    var mempool = Mempool.init(testEras())
    check mempool.addAt(validLightTx, SlotNumber(0))

    # Construct wire tx with same hash as mempool tx, but with corrupted proof
    var tamperedSignedTx = validLightTx.hashed.signedTx
    tamperedSignedTx.opProofs = @[defaultOpProofForOpcode(OpChannelInscribe).get]
    let tamperedHtx = createHashedSignedMantleTx(tamperedSignedTx).get
    # Check mempool rejects fast-path
    check mempool.getKnownValid(tamperedHtx).isNone

    # Construct block with tampered tx
    let
      blk = childBlock(genesis.header, gid, SlotNumber(1), [tamperedHtx])
      (admittedBlk, isOrphan) = admitWithTopology(blk, cs, ledger).expect("header valid")
    check not isOrphan
    let res = validateStatelessTransactions(
      admittedBlk, mempool, testLedgerConfig.eras)
    check:
      res.isErr
      res.error.kind == BlockValidationErrorKind.StatelessTxRejected
      res.error.statelessError == StatelessLedgerError.InvalidProof

  test "Tier 3: reconstructed proposal bypasses stateless validation via mempool hit (D3)":
    # 1. Construct a LeaderClaim tx with a dummy proof
    let
      op = createLeaderClaimOp(LeaderClaimPayload(
        rewardsRoot: default(RewardsRoot),
        voucherNullifier: default(VoucherNullifier),
        publicKey: mkZkPubKey(1),
      ))
      tx = SignedMantleTx(
        tx: MantleTx(ops: @[op]),
        opProofs: @[OpProof(kind: opfLeaderClaim, proofOfClaimProof: default(ProofOfClaimProof))],
      )
      vtx = mkValidTx(tx)
      htx = vtx.hashed

    var mempool = Mempool.init(testEras())
    check mempool.addAt(vtx, SlotNumber(0))

    # 2. Build block containing this transaction
    let
      genesis = testGenesisBlock()
      gid = blockId(genesis.header)
      child = childBlock(genesis.header, gid, SlotNumber(1), [htx])

    # 3. Ensure the verifier is uninitialised
    poc.resetVkForTesting()

    # 4. If Tier 3 runs stateless validation, it calls verifyProofOfClaim -> fails with VerifierNotInitialised.
    #    Because it hits the mempool pointer fast-path, it bypasses stateless validation and succeeds!
    let
      cs = ConsensusState.init(genesis.header, securityParam = 1'u64, densitySlotWindow = 100'u64, forkChoiceRule = ForkChoiceRule.Online)
      state = testGenesisLedgerState()
      ledger = Ledger[BlockId].init(gid, state, testLedgerConfig, mockVerifyLeaderProof)
      (admittedBlk, isOrphan) = admitWithTopology(child, cs, ledger).expect("header valid")
    check not isOrphan
    let res = validateStatelessTransactions(
      admittedBlk, mempool, testLedgerConfig.eras)
    check res.isOk

    # 5. Negative check: with empty mempool, Tier 3 falls back to stateless validation and FAILS with VerifierNotInitialised
    let
      emptyMempool = Mempool.init(testEras())
      resMiss = validateStatelessTransactions(
        admittedBlk, emptyMempool, testLedgerConfig.eras)
    check:
      resMiss.isErr
      resMiss.error.kind == BlockValidationErrorKind.StatelessTxRejected
      resMiss.error.statelessError == StatelessLedgerError.VerifierNotInitialised

  test "prepareBlockUpdate rejects stateful transaction failures":
    let
      sm = minimalHashedSignedTx()
      genesis = testGenesisBlock()
      gid = blockId(genesis.header)
      cs = ConsensusState.init(genesis.header, securityParam = 1'u64, densitySlotWindow = 100'u64, forkChoiceRule = ForkChoiceRule.Online)
      blk = childBlock(genesis.header, gid, SlotNumber(1), [sm])
    var state = testGenesisLedgerState()
    # Non-zero base fee causes minimalValidSignedTx with 0 transfer balance to fail fee coverage
    state.feeMarket.executionBaseFee = 1000
    state.feeMarket.storageGasPrice = 1000
    let
      ledger = Ledger[BlockId].init(gid, state, testLedgerConfig, mockVerifyLeaderProof)
      (admittedBlk3, isOrphan3) = admitWithTopology(blk, cs, ledger).expect("header valid")
    check not isOrphan3
    let
      headerState = validatePol(admittedBlk3, ledger).expect("header state")
      validBlk = validateStatelessTransactions(
        admittedBlk3, nil, testLedgerConfig.eras).expect("stateless txs")
      res = prepareBlockUpdate(validBlk, ledger, headerState)
    check res.isErr and res.error.kind == BlockValidationErrorKind.TransactionsRejected

  test "Tier 1: admitWithTopology marks isOrphan as true and bypasses PoL/txs for orphan":
    const orphanParent = Hash32([1'u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
    let
      # An orphan with invalid tx that would fail stateless validation if executed
      note = mkUtxo(value = 100, pkSeed = 1)
      badTx = mkTransferTx(@[note.id, note.id], @[mkNote(100, pkSeed = 2)])
      genesis = testGenesisBlock()
      cs = ConsensusState.init(genesis.header, securityParam = 1'u64, densitySlotWindow = 100'u64, forkChoiceRule = ForkChoiceRule.Online)
      state = testGenesisLedgerState()
      ledger = Ledger[BlockId].init(blockId(genesis.header), state, testLedgerConfig, mockVerifyLeaderProof)
      blk = childBlock(genesis.header, orphanParent, SlotNumber(1), [badTx])

    # Ingestion skips Tier 3 PoL & tx checks for orphans
    let res = admitWithTopology(blk, cs, ledger)
    check res.get.isOrphan == true

  test "bodyMatchesHeader rejects a block whose transactions or uncles do not match":
    let
      validTx = minimalValidSignedTx()
      genesis = testGenesisBlock()
      gid = blockId(genesis.header)
      blk = childBlock(genesis.header, gid, SlotNumber(1), [validTx.hashed])

    # Genuine block matches
    check blk.bodyMatchesHeader == true

    # Block with modified transaction hash fails
    var
      badTxBlk = blk
      alteredHash = validTx.hash
    alteredHash[0] = alteredHash[0] xor 0xff'u8
    let badTx = mkHashedSignedTx(validTx.hashed.signedTx, alteredHash)
    badTxBlk.txs = BlockTxs(@[badTx])
    check badTxBlk.bodyMatchesHeader == false

    # Block with modified uncle fails
    var badUncleBlk = blk
    badUncleBlk.uncleHeaders = UncleHeaders(@[sampleUncle(0x11'u8)])
    check badUncleBlk.bodyMatchesHeader == false

{.pop.}
