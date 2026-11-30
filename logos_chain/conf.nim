# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

import
  std/[strutils, uri],
  metrics,
  chronicles, chronicles/options as chroniclesOptions,
  confutils/defs, confutils/std/net,
  confutils/toml/defs as confTomlDefs,
  toml_serialization/std/net as confTomlNet,
  toml_serialization/std/uri as confTomlUri,
  stew/io2,
  json_serialization, json_serialization/std/net as jsnet,
  libp2p/multiaddress,
  ./deployment/deployment_settings,
  ./binary_common,
  ./zk/circuits

from std/os import getDataDir, `/`

export
  uri, multiaddress,
  enabledLogLevel,
  defs, parseCmdArg, completeCmdArg,
  confTomlDefs, confTomlNet, confTomlUri, jsnet,
  deployment_settings,
  binary_common

const
  # TODO: How should we select between IPv4 and IPv6
  # Maybe there should be a config option for this.
  defaultAdminListenAddress* = (static parseIpAddress("127.0.0.1"))
  defaultAdminListenAddressDesc* = $defaultAdminListenAddress
  ## Default ``--deployment-settings`` path (canonical cfgsync layout; run from repo root or override).
  defaultDeploymentSettingsPath* = "config/deployment-settings.yaml"
  minThreadCount* = 2
    ## The prover's worker fires the signal the main thread waits on.
  maxThreadCount* = 255
    ## taskpools keeps worker ids in a `uint8`; 0xFF marks an empty slot.

type ThreadCount* = distinct int
  ## Taskpool size. `0` selects one thread per CPU core.

when defined(windows):
  {.pragma: windowsOnly.}
  {.pragma: posixOnly, hidden.}
else:
  {.pragma: windowsOnly, hidden.}
  {.pragma: posixOnly.}

proc defaultCircuitsDir*(): InputDir =
  ## Platform-aware data location (`$XDG_DATA_HOME` or `~/.local/share` on
  ## Linux, `~/Library/Application Support` on macOS, `%APPDATA%` on Windows),
  ## suffixed with the pinned bundle version. XDG `data` (not `cache`) because
  ## the bundle is essential for the prover; losing it breaks the node.
  InputDir(getDataDir() / "logos-blockchain-circuits" / ExpectedCircuitsVersion)

const
  DefaultBootstrapTimeout* =
    when defined(local_testnet) or defined(unittest) or defined(test):
      1
    else:
      30

type
  LogosNetworkKind* {.pure.} = enum
    Mainnet = "mainnet"
    Testnet = "testnet"

  BNStartUpCmd* {.pure.} = enum
    lbNode ## default startup command (CLI name derived by confutils, e.g. `lb-node`)

  LBNodeConf* = object
    # When updating, coordinate option names with EL and other binaries
    configFile* {.
      desc: "Loads the configuration from a TOML file"
      name: "config-file" .}: Option[InputFile]

    logLevel* {.
      desc: "Sets the log level for process and topics (e.g. \"DEBUG; TRACE:libp2p; REQUIRED:none; DISABLED:none\")"
      defaultValue: "INFO"
      name: "log-level" .}: string

    logStdout* {.
      hidden
      desc: "Specifies what kind of logs should be written to stdout (auto, colors, nocolors, json)"
      defaultValueDesc: "auto"
      defaultValue: StdoutLogKind.Auto
      name: "log-format" .}: StdoutLogKind

    logFile* {.
      desc: "Specifies a path for the written JSON log file (deprecated)"
      name: "log-file" .}: Option[OutFile]

    logosNetwork* {.
      desc: "Logos Chain network kind: mainnet (production) or testnet (dev/test). " &
            "It sets the default data directory, and testnet permits private " &
            "addresses in AutoNAT"
      defaultValue: Mainnet
      defaultValueDesc: "mainnet"
      name: "network" .}: LogosNetworkKind

    dataDirFlag* {.
      desc: "The directory where nimbus will store all blockchain data"
      abbr: "d"
      name: "data-dir" .}: Option[OutDir]

    validatorsDirFlag* {.
      desc: "A directory containing validator keystores"
      name: "validators-dir" .}: Option[InputDir]

    verifyingWeb3Signers* {.
      desc: "Remote Web3Signer URL that will be used as a source of validators"
      name: "verifying-web3-signer-url" .}: seq[Uri]

    provenBlockProperties* {.
      desc: "The field path of a block property that will be sent for verification to the verifying Web3Signer (for example \".execution_payload.fee_recipient\")"
      name: "proven-block-property" .}: seq[string]

    web3Signers* {.
      desc: "Remote Web3Signer URL that will be used as a source of validators"
      name: "web3-signer-url" .}: seq[Uri]

    web3signerUpdateInterval* {.
      desc: "Number of seconds between validator list updates"
      name: "web3-signer-update-interval"
      defaultValue: 3600 .}: Natural

    secretsDirFlag* {.
      desc: "A directory containing validator keystore passwords"
      name: "secrets-dir" .}: Option[InputDir]

    eraDirFlag* {.
      hidden
      desc: "A directory containing era files"
      name: "era-dir" .}: Option[InputDir]

    web3ForcePolling* {.
      hidden
      name: "web3-force-polling" .}: Option[bool]

    noEl* {.
      defaultValue: false
      desc: "Don't use an EL. The node will remain optimistically synced and won't be able to perform validator duties"
      name: "no-el" .}: bool

    optimistic* {.
      hidden # deprecated > 22.12
      desc: "Run the node in optimistic mode, allowing it to optimistically sync without an execution client (flag deprecated, always on)"
      name: "optimistic".}: Option[bool]

    requireEngineAPI* {.
      hidden  # Deprecated > 22.9
      desc: "Require Nimbus to be configured with an Engine API end-point after the Bellatrix fork epoch"
      name: "require-engine-api-in-bellatrix" .}: Option[bool]

    nonInteractive* {.
      desc: "Do not display interactive prompts. Quit on missing configuration"
      name: "non-interactive" .}: bool

    netKey* {.
      desc: "Network (Ed25519) private key: the 32-byte seed as 64 hex " &
            "characters. For test setups only. Do not use in production: " &
            "Use --netkey-file instead. Default: a new random key on every start"
      name: "netkey" .}: Option[string]

    netKeyFile* {.
      desc: "File that holds the network private key in the --netkey format. " &
            "Absolute path, or relative to the working directory"
      name: "netkey-file" .}: Option[string]

    agentString* {.
      defaultValue: "nimbus",
      desc: "Node agent string which is used as identifier in network"
      name: "agent-string" .}: string

    subscribeAllSubnets* {.
      defaultValue: false,
      desc: "Subscribe to all subnet topics when gossiping"
      name: "subscribe-all-subnets" .}: bool

    peerdasSupernode* {.
      defaultValue: false,
      desc: "Subscribe to all column subnets, thereby becoming a PeerDAS supernode"
      name: "peerdas-supernode" .}: bool

    lightSupernode* {.
      defaultValue: false,
      desc: "Subscribe to the first half of column subnets"
      name: "light-supernode" .}: bool

    numThreads* {.
      defaultValue: ThreadCount(0),
      desc: "Number of worker threads (\"0\" = use as many threads as there are CPU cores available)"
      name: "num-threads" .}: ThreadCount

    # https://github.com/ethereum/execution-apis/blob/v1.0.0-beta.3/src/engine/authentication.md#key-distribution
    jwtSecret* {.
      desc: "A file containing the hex-encoded 256 bit secret key to be used for verifying/generating JWT tokens"
      name: "jwt-secret" .}: Option[InputFile]

    case cmd* {.
      command
      defaultValue: BNStartUpCmd.lbNode .}: BNStartUpCmd

    of BNStartUpCmd.lbNode:
      runAsServiceFlag* {.
        windowsOnly
        defaultValue: false,
        desc: "Run as a Windows service"
        name: "run-as-service" .}: bool

      bootstrapNodes* {.
        desc: "Specifies one or more bootstrap nodes to use when connecting to the network"
        abbr: "b"
        name: "bootstrap-node" .}: seq[string]

      bootstrapNodesFile* {.
        desc: "Specifies a line-delimited file of bootstrap Ethereum network addresses"
        defaultValue: ""
        name: "bootstrap-file" .}: InputFile

      bootstrapTimeout* {.
        desc: "Timeout in seconds to wait for bootstrap peers before aborting IBD"
        defaultValue: DefaultBootstrapTimeout
        name: "bootstrap-timeout" .}: int

      bootstrap* {.
        desc: "Start with the Bootstrap fork choice rule (Ouroboros Genesis) regardless of saved state; unrelated to --bootstrap-node"
        defaultValue: false
        name: "bootstrap" .}: bool

      prolongedBootstrapPeriod* {.
        desc: "Time in seconds that the node stays in the Prolonged Bootstrap Period after the initial block download; 0 skips the period"
        defaultValueDesc: "86400"
        name: "prolonged-bootstrap-period" .}: Option[uint32]

      listenAddress* {.
        desc: "Listening address for Logos Chain libp2p traffic"
        defaultValueDesc: "*"
        name: "listen-address" .}: Option[IpAddress]

      quicPort* {.
        desc: "UDP port for the QUIC (libp2p) listener"
        defaultValue: 5001
        name: "quic-port" .}: Port

      restPort* {.
        desc: "Listening HTTP port of the REST API server"
        defaultValue: 5050
        name: "rest-port" .}: Port

      maxPeers* {.
        desc: "The target number of peers to connect to"
        defaultValue: 160 # 5 (fanout) * 64 (subnets) / 2 (subs) for a heathy mesh
        name: "max-peers" .}: int

      hardMaxPeers* {.
        desc: "The maximum number of peers to connect to. Defaults to maxPeers * 1.5"
        name: "hard-max-peers" .}: Option[int]

      advertisedAddresses* {.
        desc: "Public address URIs to advertise in libp2p Identify (e.g. quic://198.51.100.1:5001 or quic://[2001:db8::1]:5001)"
        defaultValue: @[]
        name: "advertised-address" .}: seq[Uri]

      nodeName* {.
        desc: "A name for this node that will appear in the logs. " &
              "If you set this to 'auto', a persistent automatically generated ID will be selected for each --data-dir folder"
        defaultValue: ""
        name: "node-name" .}: string

      metricsEnabled* {.
        desc: "Enable the metrics server"
        defaultValue: false
        name: "metrics" .}: bool

      metricsAddress* {.
        desc: "Listening address of the metrics server"
        defaultValue: defaultAdminListenAddress
        defaultValueDesc: $defaultAdminListenAddressDesc
        name: "metrics-address" .}: IpAddress

      metricsPort* {.
        desc: "Listening HTTP port of the metrics server"
        defaultValue: 8008
        name: "metrics-port" .}: Port

      deploymentSettingsFile* {.
        desc: "cfgsync deployment-settings YAML (network protocol IDs, mempool pubsub topic, cryptarchia gossipsub protocol)"
        defaultValue: InputFile(defaultDeploymentSettingsPath)
        name: "deployment-settings" .}: InputFile

      circuitsDir* {.
        desc: "Directory containing the logos-blockchain-circuits release bundle " &
              "(install via scripts/setup-logos-blockchain-circuits.sh)"
        defaultValue: defaultCircuitsDir()
        defaultValueDesc: "<platform data>/logos-blockchain-circuits/<version>"
        name: "circuits-dir" .}: InputDir

  EraNetworkConfig* = object
    ## Protocol name and topics that are bound to one era of the chain.
    chainSyncProtocol*: string
    mempoolTopic*: string
    proposalTopic*: string

  NetworkConfig* = object
    ## Network settings from ``LBNodeConf`` and ``DeploymentSettings``. The node
    ## makes them one time at startup.
    listenAddress*: Option[IpAddress]
    quicPort*: Port
    announcedAddresses*: seq[MultiAddress]
    kadProtocolName*: string
    identifyProtocolName*: string
    # The node layer reads these names; the libp2p stack does not. They are
    # here so that all network names have one source.
    era*: EraNetworkConfig
    maxPeers*: int
    hardMaxPeers*: Option[int]
    agentString*: string
    autonatAllowPrivateAddresses*: bool
    bootstrapNodes*: seq[string]
    bootstrapNodesFile*: InputFile
    bootstrapTimeout*: int
    netKey*: Option[string]
    netKeyFile*: Option[string]

func parseCmdArg*(T: type Uri, input: string): T
                 {.raises: [ValueError].} =
  parseUri(input)

func completeCmdArg*(T: type Uri, input: string): seq[string] =
  return @[]

func `==`*(a, b: ThreadCount): bool {.borrow.}
func `$`*(t: ThreadCount): string {.borrow.}

func init(T: type ThreadCount, count: int): Result[ThreadCount, string] =
  ## `0` or `minThreadCount .. maxThreadCount`, checked at config load.
  if count != 0 and (count < minThreadCount or count > maxThreadCount):
    return err("Invalid number of threads: " & $count & " (0 or " &
      $minThreadCount & ".." & $maxThreadCount & ")")
  ok(ThreadCount(count))

func parseCmdArg*(T: type ThreadCount, input: string): T
                 {.raises: [ValueError].} =
  ThreadCount.init(parseInt(input)).valueOr:
    raise newException(ValueError, error)

func completeCmdArg*(T: type ThreadCount, input: string): seq[string] =
  return @[]

proc readValue*(r: var TomlReader, value: var ThreadCount)
               {.raises: [SerializationError, IOError].} =
  value = ThreadCount.init(r.parseInt(int)).valueOr:
    raise newException(SerializationError, error)

proc dataDir*(config: LBNodeConf): OutDir =
  config.dataDirFlag.get(OutDir defaultDataDir("logos_chain_node", $config.logosNetwork))

func runAsService*(config: LBNodeConf): bool =
  config.runAsServiceFlag

func announcedAddress(uri: Uri, defaultPort: Port): Result[MultiAddress, string] =
  if uri.hostname.len == 0:
    return err("Missing hostname in advertised URI: " & $uri)

  let
    proto = if uri.isIpv6: "ip6" else: "ip4"
    port = if uri.port.len > 0: uri.port else: $defaultPort

  MultiAddress.init("/" & proto & "/" & uri.hostname & "/udp/" & port & "/quic-v1")

func announcedAddresses*(
    advertisedAddresses: seq[Uri],
    defaultPort: Port,
): seq[MultiAddress] =
  var addresses: seq[MultiAddress]
  for u in advertisedAddresses:
    let ep = announcedAddress(u, defaultPort).valueOr:
      continue
    addresses.add(ep)
  addresses

func networkConfig*(config: LBNodeConf, deployment: DeploymentSettings): NetworkConfig =
  NetworkConfig(
    listenAddress: config.listenAddress,
    quicPort: config.quicPort,
    announcedAddresses: announcedAddresses(config.advertisedAddresses, config.quicPort),
    kadProtocolName: deployment.network.kademliaProtocolName,
    identifyProtocolName: deployment.network.identifyProtocolName,
    era: EraNetworkConfig(
      chainSyncProtocol: deployment.network.chainSyncProtocolName,
      mempoolTopic: deployment.mempool.pubsubTopic,
      proposalTopic: deployment.cryptarchia.gossipsubProtocol,
    ),
    maxPeers: config.maxPeers,
    hardMaxPeers: config.hardMaxPeers,
    agentString: config.agentString,
    # Testnets may advertise loopback/private addresses; mainnet dial-back should
    # only prove public reachability.
    autonatAllowPrivateAddresses: config.logosNetwork == Testnet,
    bootstrapNodes: config.bootstrapNodes,
    bootstrapNodesFile: config.bootstrapNodesFile,
    bootstrapTimeout: config.bootstrapTimeout,
    netKey: config.netKey,
    netKeyFile: config.netKeyFile,
  )

template writeValue*(writer: var JsonWriter,
                     value: TypedInputFile|InputFile|InputDir|OutPath|OutDir|OutFile) =
  writer.writeValue(string value)

proc formatIt*(v: Option[IpAddress]): string =
  if v.isSome():
    $v.get()
  else:
    "*"

{.pop.}
