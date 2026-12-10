# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option, this file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}
{.used.}

import
  std/sets,
  unittest2,
  results,
  libp2p/multiaddress,
  ./[test_helpers, test_utxo_helpers],
  ../../../logos_chain/core/mantle/primitives,
  ../../../logos_chain/ledger/sdp/state,
  ../../../logos_chain/zk/poseidon2/hasher

suite "ledger/sdp/state":
  test "validateLocator accepts valid locator and rejects oversized ones":
    let good = MultiAddress.init("/ip4/127.0.0.1/tcp/30303").tryGet()
    check:
      isValidLocator(good)
      MultiAddress.init("not-a-multiaddr").isErr

    var longMaStr = "/ip4/127.0.0.1/tcp/30303"
    while MultiAddress.init(longMaStr).tryGet().data().buffer.len <= MaxLocatorMultiaddrBytes:
      longMaStr &= "/ip4/1.1.1.1"
    let tooLong = MultiAddress.init(longMaStr).tryGet()
    check not isValidLocator(tooLong)

  func seedNoteId(seed: byte): NoteId =
    var bytes: array[32, byte]
    bytes[0] = seed
    frFromBytesLE(bytes).get

  func seedDeclId(seed: byte): DeclarationId =
    var id: DeclarationId
    id[0] = seed
    id

  proc checkInvariants(state: SdpState) =
    check:
      state.providers.len == state.declarations.len
    for declId, info in state.declarations.pairs:
      check:
        (info.service, info.providerId) in state.providers
        info.serviceNoteId in state.serviceNotes
      let declsInNote = state.serviceNotes.get(info.serviceNoteId).get()
      check declId in declsInNote

  test "stores declarations and service notes":
    var state = SdpState.init()
    let
      declId = seedDeclId(1)
      noteId = seedNoteId(2)

    check:
      declId notin state.declarations
      getDeclaration(state, declId).isNone

    var info: DeclarationInfo
    info.service = ServiceType.bn
    info.created = EpochNumber(10)
    state = insertDeclaration(state, declId, info)
    check:
      declId in state.declarations
      getDeclaration(state, declId).get().created == EpochNumber(10)

    state = addDeclarationToServiceNote(state, noteId, declId)
    check:
      noteId in state.serviceNotes
      getServiceNote(state, noteId).get().len == 1

    let otherDecl = seedDeclId(3)
    state = addDeclarationToServiceNote(state, noteId, otherDecl)
    check getServiceNote(state, noteId).get().len == 2

    state = removeDeclarationFromServiceNote(state, noteId, otherDecl)
    check noteId in state.serviceNotes
    state = removeDeclarationFromServiceNote(state, noteId, declId)
    check noteId notin state.serviceNotes

    state = removeDeclaration(state, declId)
    check declId notin state.declarations

  test "finalizeWithdrawals removes declarations and unlocks notes":
    var state = SdpState.init()
    let
      declId = seedDeclId(7)
      noteId = seedNoteId(8)
    var info: DeclarationInfo
    info.service = ServiceType.bn
    info.serviceNoteId = noteId
    info.withdrawAt = Opt.some(EpochNumber(5))
    state = insertDeclaration(state, declId, info)
    state = addDeclarationToServiceNote(state, noteId, declId)

    state = finalizeWithdrawals(state, 5)
    check:
      declId in state.declarations
      noteId in state.serviceNotes

    state = finalizeWithdrawals(state, 6)
    check:
      declId notin state.declarations
      noteId notin state.serviceNotes

  test "finalizeWithdrawals removes a declaration when epochs are skipped":
    # Breaks if finalizeWithdrawals compares with ==.
    var
      state = SdpState.init()
      info: DeclarationInfo
    let
      declId = seedDeclId(13)
      noteId = seedNoteId(14)
    info.serviceNoteId = noteId
    info.withdrawAt = Opt.some(EpochNumber(5))
    state = insertDeclaration(state, declId, info)
    state = addDeclarationToServiceNote(state, noteId, declId)

    state = finalizeWithdrawals(state, 8)
    check declId notin state.declarations
    check noteId notin state.serviceNotes

  test "finalizeWithdrawals keeps a declaration withdrawn at the epoch limit":
    # Breaks if the compare becomes `withdrawAt + 1 <= currentEpoch`, which
    # wraps at the limit.
    var
      state = SdpState.init()
      info: DeclarationInfo
    let
      declId = seedDeclId(15)
      noteId = seedNoteId(16)
    info.serviceNoteId = noteId
    info.withdrawAt = Opt.some(high(EpochNumber))
    state = insertDeclaration(state, declId, info)
    state = addDeclarationToServiceNote(state, noteId, declId)

    state = finalizeWithdrawals(state, high(EpochNumber))
    check declId in state.declarations
    check noteId in state.serviceNotes

  test "SdpState preserves invariants across declare, active, withdraw, and finalization":
    var seeded1 = seedDeclaration(pkSeed = 1, declareEpoch = 1)
    let seeded2 = seedDeclaration(pkSeed = 2, declareEpoch = 1)
    checkInvariants(seeded1.registry.state)

    # Apply second declaration into seeded1 registry
    seeded1.registry = applySdpDeclare(seeded1.registry, seeded2.declaration, 1).get()
    checkInvariants(seeded1.registry.state)

    # Execute active on decl 1
    let
      activeMsg1 = ActiveMessage(
        declarationId: seeded1.declId,
        nonce: nonce(1, 1),
      )
      decl1 = seeded1.registry.state.declarations.get(seeded1.declId).get()
    seeded1.registry = applySdpActive(seeded1.registry, activeMsg1, decl1, 2)
    checkInvariants(seeded1.registry.state)

    # Execute withdraw on decl 1 at epoch 5
    let
      withdrawMsg1 = WithdrawMessage(
        declarationId: seeded1.declId,
        nonce: nonce(1, 2),
      )
      decl1Active = seeded1.registry.state.declarations.get(seeded1.declId).get()
    seeded1.registry = applySdpWithdraw(seeded1.registry, withdrawMsg1, decl1Active, 5)
    checkInvariants(seeded1.registry.state)

    # The withdrawal at epoch 5 sets withdraw_at to 7. Epochs 6 and 7 keep
    # the declaration.
    seeded1.registry = onEpochStarted(seeded1.registry, 6)
    checkInvariants(seeded1.registry.state)
    check seeded1.declId in seeded1.registry.state.declarations
    seeded1.registry = onEpochStarted(seeded1.registry, 7)
    checkInvariants(seeded1.registry.state)
    check seeded1.declId in seeded1.registry.state.declarations

    # Epoch 8 removes the declaration.
    seeded1.registry = onEpochStarted(seeded1.registry, 8)
    checkInvariants(seeded1.registry.state)
    check seeded1.declId notin seeded1.registry.state.declarations

  test "a withdrawing declaration still blocks its ids":
    # The zk_id case fails if the declaration ID is not service and zk_id.
    var seeded = seedDeclaration(pkSeed = 4, declareEpoch = 1)
    let
      withdraw = WithdrawMessage(
        declarationId: seeded.declId,
        nonce: nonce(1, 1),
      )
      declaration = getDeclaration(seeded.registry.state, seeded.declId).get()
    seeded.registry = applySdpWithdraw(seeded.registry, withdraw, declaration, 1)
    # The withdrawal at epoch 1 removes the declaration at epoch 4.
    seeded.registry = onEpochStarted(seeded.registry, 3)
    check seeded.declId in seeded.registry.state.declarations
    let
      utxo = mkUtxo(value = 200, pkSeed = 5)
      store = seeded.store.insert(utxo.id, utxo).store
      fresh = DeclarationMessage(
        serviceType: ServiceType.bn,
        locators: @[mkLocator(30305)],
        providerId: mkProvider(5),
        serviceNoteId: utxo.id,
        zkId: mkZkPubKey(6),
      )
    var
      sameZkId = fresh
      sameProvider = fresh
      sameNote = fresh
    sameZkId.zkId = seeded.declaration.zkId
    sameProvider.providerId = seeded.declaration.providerId
    sameNote.serviceNoteId = seeded.declaration.serviceNoteId
    check:
      execDeclare(seeded.registry, sameZkId, store, 3).error ==
        DuplicateDeclaration
      execDeclare(seeded.registry, sameProvider, store, 3).error ==
        DuplicateProviderId
      execDeclare(seeded.registry, sameNote, store, 3).error ==
        NoteAlreadyUsedForService

  test "a redeclaration starts a new nonce lifecycle and rejects the old nonces":
    # Fails if the declaration ID changes with the locators, or if a nonce
    # from the earlier lifecycle passes the nonce check.
    var seeded = seedDeclaration(pkSeed = 6, declareEpoch = 1)
    let declaration = getDeclaration(seeded.registry.state, seeded.declId).get()
    seeded.registry = applySdpWithdraw(
      seeded.registry,
      WithdrawMessage(declarationId: seeded.declId, nonce: nonce(1, 1)),
      declaration, 1)
    # withdraw_at is 3, so the boundary of epoch 4 removes the declaration.
    seeded.registry = onEpochStarted(seeded.registry, 4)
    check seeded.declId notin seeded.registry.state.declarations

    var redeclaration = seeded.declaration
    redeclaration.locators = @[mkLocator(30306)]
    check validateSdpDeclareState(
      redeclaration, seeded.registry.params.minStake, seeded.store,
      ChannelNotes.init(), seeded.registry.state).isOk
    seeded.registry = applySdpDeclare(seeded.registry, redeclaration, 4).expect(
      "test SDP config has parameters for the service")
    let info = getDeclaration(seeded.registry.state, seeded.declId).get()
    check:
      declarationId(redeclaration) == seeded.declId
      info.nonce == nonce(4, 0)
    for replayed in [nonce(1, 1), nonce(1, 2)]:
      let replay = WithdrawMessage(declarationId: seeded.declId, nonce: replayed)
      check execWithdraw(seeded, replay, 4).error == InvalidNonce

{.pop.}
