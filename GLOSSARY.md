# PeerHost

PeerHost coordinates shared, turn-based peer hosting of a single Minecraft **World** so any authorized player can take over as **Host** when nobody is actively hosting, without keeping a dedicated game server running full time.

## Language

### Roles & Infrastructure

**Coordinator Server**:
The always-on central authority that stores the canonical **World**, arbitrates the active **Session** and **Lease Lock**, publishes the **Sync Policy**, and serves **Client Distribution** bundles.
_Avoid_: Backend, master server, relay, API server

**Host**:
The single authorized peer currently holding the **Lease Lock**, running the game server locally, exposing gameplay through a **Tunnel**, and uploading **World** changes to the **Coordinator Server**.
_Avoid_: Owner, leader, primary node, active client

**Participant**:
A connected peer running the client while another player is **Host**, keeping its local copy of the **World** synchronized in read-only mode so it can assume hosting later.
_Avoid_: Follower, guest, standby client, viewer

**Tunnel**:
A private outbound network conduit that exposes either the **Coordinator Server** or the active **Host**'s game server at a stable hostname without opening inbound firewall ports.
_Avoid_: Proxy, VPN, port forward, ingress

### World State & Synchronization

**World**:
The authoritative collection of game server save files, configuration, and runtime assets synchronized between the **Coordinator Server**, the active **Host**, and each **Participant**.
_Avoid_: Save, realm, map, project folder

**Session**:
A single bounded period during which a specific **Host** owns and runs the **World**, lasting from claim until explicit release or **Lease Lock** expiry.
_Avoid_: Active run, hosting window, shift

**Lease Lock**:
The exclusive, time-limited hosting claim granted by the **Coordinator Server** to one **Host** for the duration of a **Session**, preventing concurrent conflicting uploads to the **World**.
_Avoid_: Mutex, session lock, host token, write claim

**Heartbeat**:
A periodic liveness proof sent by the active **Host** to renew its **Lease Lock** before expiry.
_Avoid_: Ping, keepalive, health check, poll

**Manifest**:
An inventory of files in the **World** or in a **Client Distribution**, pairing each relative path with its content digest and size so peers can detect drift.
_Avoid_: File index, snapshot, catalog, diff list

**Sync Policy**:
The server-defined classification rules dividing **World** paths into mutable, read-only, restricted, and ignored sets, along with synchronization mode and runtime launch parameters.
_Avoid_: Filter list, ignore rules, upload config

### Client Delivery

**Client Distribution**:
The curated set of PeerHost client files published by the **Coordinator Server** for peers to verify and update against before starting a **Session** or joining as a **Participant**.
_Avoid_: Client bundle, release drop, app files

**Launcher**:
The self-updated desktop manager that provisions the required language and game runtimes, reconciles the local installation against the **Client Distribution**, and starts the PeerHost client.
_Avoid_: Updater, runner, wrapper

**Bootstrapper**:
The minimal standalone entry executable shipped to players once; it verifies a local runtime exists, retrieves the **Launcher** from the **Coordinator Server**, and hands off execution.
_Avoid_: Installer, stub, loader, entry exe
