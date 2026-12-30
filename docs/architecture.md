# Architecture

This document explains how dwaalspoor-vpn works, why it was made this way, and where it ends.

## Two identities

Every node has two, and nothing in the protocol links them:

| | Router | Destination |
|---|---|---|
| Known to | everyone, with IP address | only those who know the hash or name |
| Does | forward traffic of others | offer and visit services |
| Reputation | yes | no |
| Address | `ip:port` | `<hash>.dwaalspoor` |

With one identity for both, your name would lead straight to your IP address.

A hash is SHA-256 over the public keys. It cannot be chosen or predicted, and whoever answers must hold the matching private keys. The IPv6 address (`fd5a::/16`) comes from the hash too. An exit is the exception: it is public by definition.

## The layers

```
program   ──►  TUN interface or SOCKS5
               stateful firewall            only replies come in
session        end to end                   KEM + signature, forward secrecy
tunnel         onion layers                 one per hop, fixed cell size
link           QUIC between two routers     TLS 1.3 with ML-KEM, over UDP
```

### Link

QUIC gives for free what would otherwise take months: retry tokens against forged senders, changing networks without a new handshake, and streams next to separate datagrams. Both sides sign a value that is unique to this TLS session. With someone in between there are two sessions, and the signature does not match.

If a cell does not fit through the path, for example on a mobile connection with a small MTU, it travels over a stream.

### Tunnel

Tunnels go one way, as in i2p. A message goes through an outgoing tunnel of the sender to the entrance of an incoming tunnel of the receiver. There and back are different routes.

- **Every cell has the same size.** A relay cannot tell from a cell where in the tunnel it is.
- **LIONESS instead of an ordinary stream cipher.** If anyone changes one bit, the whole cell becomes noise. So a relay cannot mark a cell to recognise it further on.
- **Repeated cells** are dropped by a Bloom filter of fixed size in memory.
- **Build messages always have 8 slots**, whatever the number of hops. Each hop opens the first slot, peels a layer off the rest and fills up the end with noise.
- **The first relay comes from a fixed set of three** that stays the same for weeks. If you chose a new one every ten minutes, sooner or later you would almost certainly sit next to a malicious one. When none of the three answers, the set grows by one, up to eight. It never falls back to just anyone.
- **Test packets look like ordinary ones.** Otherwise the relay at the end could see which outgoing and which incoming tunnel belong together.
- **Two relays from the same network range** (/16 or /32) never end up in one tunnel.

### Session

A handshake costs the caller a small puzzle and the receiver one hash to check it. Only then comes the expensive computation. The keys depend on two KEM exchanges, one of them with a throwaway key. Someone who records everything now and steals the long-term keys later cannot open it.

### IP

On the wire the overlay network is IPv6. If a system or program has no IPv6, every destination also gets a local IPv4 address from `198.19.0.0/16`. That address is valid only on your computer.

Services and the exit run on a TCP/IP stack inside the program (gVisor). The kernel of the host never sees their packets, so a forgotten firewall rule cannot open anything.

### Your own name as an entrance

An exit for people you know, and a home network, do not use the public exit address but the node's own name. These are two separate entrances:

| Entrance | For whom | Where to |
|---|---|---|
| Exit address | everyone, with `exit.enabled` | only the internet, never private networks |
| Own name | those in `exit.allow` | the internet |
| Own name | those in `lan.allow` | the networks in `lan.share` |

Anyone not on the list gets no answer, not even a refusal. Otherwise anyone could try out which name belongs to which IP address.

### Staying outside the tunnel

The node's own packets must go around the tunnel, everything else through it. Each system does this differently:

- **Linux**: a mark on the socket, a separate routing table, and rules that refuse what that table does not take. Only private networks still use the ordinary routes, without DNS.
- **Windows**: routes through wintun, and WFP filters that let through only the node, the tunnel, the local network and DHCP.
- **macOS and BSD**: two layers of routes. The upper ones go through the tunnel, the lower ones refuse. If the tunnel disappears, the lower ones remain. This is [weaker](exit.md#the-kill-switch-per-system) than on the other systems.

### The leak test

Every publicly reachable node answers a 64-byte question on its UDP port with the address the question came from. The answer is as large as the question, so an attacker cannot use it for amplification.

## Cryptography

| Purpose | Choice |
|---|---|
| Key exchange | X25519 + ML-KEM-1024 (link: X25519MLKEM768) |
| Signatures | Ed25519 + ML-DSA-65, both must be valid |
| Encryption | ChaCha20-Poly1305, 256 bit |
| Onion layer | LIONESS from ChaCha20 and BLAKE2b |
| Database | AES-256-XTS over the whole file |
| Proof of work | Argon2id with 8 MiB (identity), SHA-256 (names, handshakes) |

Why ML-KEM at level 5 and ML-DSA at level 3? Traffic can be recorded now and broken in twenty years, so that gets the highest level. A signature only has to hold now, and the larger variant would make every record 2 kB heavier.

The post-quantum algorithms come from the Go standard library. There are no home-made primitives. The protocol around them is our own design, and that is where the risk is.

## Finding each other

- **Start**: a seed gives a handful of routers. A network range gets the same selection for an hour, so mapping the whole network takes long.
- **After that**: nodes exchange routers with their neighbours.
- **DHT** for entrances (lease sets) and names, with five copies. Questions travel sealed through a tunnel: whoever answers does not know who asked. What a destination publishes goes through its own tunnels, so nobody can link it to what the same node looks up. The key space rotates daily, so nobody can settle permanently next to a victim. The rotation can be predicted, and an identity next to a victim costs seconds. So a record is also stored with, and looked up at, the closest routers that a node knows for at least three days. For a name those decide.
- **What that leaves**: a patient attacker can put identities in the network days before he needs them, for one day each. And a node that is new itself knows nobody for days. It asks five random routers for theirs, and refuses a name when there is doubt.
- **Reachability**: a third node calls you back from a fresh socket. Neighbours in two networks must agree about your address, because one of them could lie. If that fails, the node asks UPnP or NAT-PMP for a port. If that fails too, introducers show others the way with hole punching.

A node that knows nobody asks a reseed server for seeds: one JSON file over HTTPS. This happens only when no seeds are set. The server can send a newcomer to a fake network, but it cannot read or change anything.

## Mixing IPv4 and IPv6

Every router announces which protocols it can connect over, based on its setting, its routes and what actually works. When a tunnel is built, each relay must be able to reach the next. For the far end, which meets relays of strangers, a router with both protocols is preferred.

## Mixing versions

- **Unknown is not an error.** Records have a format number and room for later fields. What a node does not know, it skips or passes on unchanged. Nobody gets penalty points for that.
- **New features are a flag** in the business card of a router. You use them only with those who have them.
- **Equal or newer versions get a 25% bonus** when relays are chosen. No more than that, and a very high number gains nothing extra: anyone can claim to be new. How a node behaves counts for more.

## Reputation

```
score = 40% own experience + 20% age + 20% reachability + 20% opinion of others
```

- **New starts low**, not neutral. Throwing away a bad name and starting over never pays.
- **Age counts from the moment we first saw a router.** It cannot be claimed.
- **The opinion of others** counts for at most 20 points, is weighted by the score of the judge, uses the median, and gives one vote per network range. A thousand fake nodes in one data centre are one vote.
- **Provable offences**, such as forged records, lead to a ban that gets longer each time.
- Nodes share only whether a router was reachable. Sharing experience with tunnels would reveal with whom you build them.

## Network integrity

The block on the dashboard and `dwaalspoor-vpn integrity` show only what your node measures itself. Claims of others do not count.

| What | How |
|---|---|
| Tunnel tests | The node sends packets to itself, out through one tunnel and back through another. Such a packet returns only if every relay did its work and nobody changed a byte |
| Spread | In how many networks your node had contact with others. If more than half of those are in one network, one owner has a lot of influence |
| Trust | Scores of 60 and up, 25 to 60, and lower. A new node starts at 33 |
| Foul play | Banned nodes, forged records, and names nodes disagree about |

If more than 10 percent of the tests get lost it says *Watch this*, and above 30 percent *Not good*. Some loss is normal: other people's computers go off without saying goodbye.

## Restarting

The node restarts inside the same process, so it works the same way everywhere. If it cannot start with the new settings or a restored backup, the old ones come back and that goes into the audit log. The kill switch stays up meanwhile.

**Saying goodbye.** A node that stops tells its neighbours, and everyone who has a session with it. Without that, the other side notices only when nothing comes back, and that takes long. Callers rebuild their tunnels and retry in short steps, so a service that restarts is usually back within a few seconds.

- If a relay disappears, its neighbours pass that on along the tunnel, up to the owner. The owner looks for another route at once.
- The other way around too: whoever no longer needs a tunnel signs it off. The relays get their slot back immediately.
- Only a neighbour in the tunnel itself is believed. It could already break the tunnel anyway.
- Older nodes do not know this message and skip it.

## Names

A name is a signed record with some work in it. Short names cost more. First come, first served, for 30 days at a time. A client asks several nodes and follows the weighted majority. At least two in five of the nodes it asked must know the name. The nodes that keep a name change every day, and a new one asks the previous ones who has it before it believes a newcomer. The first answer is then pinned in your address book: if the network changes its mind, you get a warning and the old address stays.

Fully decentralised, readable and unbreakable at the same time does not exist. In a young network, someone with many nodes can hijack a new name before you look it up. If it matters, share the hash, or pin the name yourself with `dwaalspoor-vpn name add`.

## Protection against attacks

| Attack | Defence |
|---|---|
| UDP flood, forged senders | QUIC retry above 30 handshakes per second, and earlier for a single network range. An unproven address counts for nothing |
| Occupying all connections | When full, the link goes that nobody needs, from the busiest network range, that has been silent longest. A link that carries tunnels only goes when its network has more places than the newcomer |
| Occupying all tunnels | From half full, a relay asks for a puzzle that gets harder. Completely full: the tunnel with the least work makes room |
| Flooding a service | More visitors than it can handle: the puzzle gets harder, and whoever did the most work goes first |
| Getting tunnels torn down by staying silent | The node does not believe the silence, but tests its tunnel itself |
| Flooding the DHT or pushing records out | A limit per neighbour and per node, fixed memory bounds. New records displace only other new ones |
| Using up bandwidth | Token bucket on everything you forward. When scarce, every tunnel gets an equal share |
| Using a relay as a weapon | At most two new connections per second per tunnel, and a limit per network for all connections that others ask for |
| Replaying a handshake | One solved puzzle counts once, and a session that somebody else starts is only used after something came in on it |
| Sybil: thousands of fake nodes | Argon2id per identity, six routers per network range, age, one vote and one DHT copy per range. All addresses of a node count, and so does the one it connects from. A node that says it is somewhere else gets a link only when it answers there. Nodes behind NAT that we only heard of count as one network together. For the minimum of three networks, only nodes count that we had a link with |
| Pushing known nodes out of the list | A new node only takes the place of one with a lower score |
| Guessing who you are by elimination | At least 4 other nodes, otherwise not a single tunnel is built. Only the owner can choose fewer, and then the warning stays |
| Eclipse: surrounding a victim | Daily rotating key space, a second way to every record over routers that we know for days, fixed first relays |
| Taking over a name | Two in five of all routers that were asked must know it, and three in five of those that know it must agree. New holders of a name ask the ones of yesterday first |
| Marking or replaying cells | LIONESS and a Bloom filter |
| Interception | Signature over the TLS session, hash as address |
| A misled agent | Scopes per token, an audit log it cannot erase, a limit on actions, and keys and its own scopes out of reach |
| Websites that call your local API | Checks on Host, Origin and a secret in a header, strict CSP |
| Websites that point their name to your network | In `full` mode, answers from outside with a private address are refused |
| Another user of this computer who takes our port | The node proves that it knows the token before the CLI sends it. A login code only works for the user who asked for it (Linux) |

The attacks run as tests in `internal/node/siege_test.go` and `attack_test.go`.

### The price of a tunnel

The build message of a tunnel has room for a puzzle per relay. A relay with enough room does not look at it. When more than half is taken, it refuses and names its price, from 12 to 24 bits. The builder does that work and tries again at once. 24 bits is about one second of computation. A relay that refuses because it is busy loses no reputation.

The puzzle contains a random value of the relay that changes every ten minutes, so nobody can solve puzzles in advance. Nodes of version 0.4 do not know that value, and older ones do not know the puzzle at all. They get no slot at a relay that is more than half full, and choose another.

## What it cannot do

- **Someone who sees both ends** can link traffic by time and volume. That is true for every fast anonymity network, including Tor and i2p. Dummy traffic and fixed cell sizes make it harder, not impossible.
- **Give much anonymity in a small network.** Four other nodes is the minimum to build anything, not a guarantee. If those four belong to the same person, that person sees everything.
- **Hide that you take part.** Your provider sees UDP to many addresses, and your router is listed publicly in the network. To avoid the latter, switch `participate.enabled` off.
- **Get around censorship.** The traffic is not disguised.
- **Protect you from yourself**: logging in, cookies and a recognisable writing style.

## Comparison

| | dwaalspoor-vpn | i2p | Tor |
|---|---|---|---|
| Purpose | whole machine and services | services | web and services |
| Tunnels | one direction | one direction | two directions |
| Traffic | every IP packet: TCP and UDP | TCP and datagrams | TCP only |
| Post-quantum | everywhere, hybrid | partly | partly |
| Discovery | DHT and gossip | DHT | central directory authorities |
| Age and research | zero years | over twenty years | over twenty years |

The bottom row is the most important one.

## The code

| Directory | |
|---|---|
| `cryptox`, `ident`, `wire` | Crypto, identities, message format |
| `link`, `natmap`, `limit` | QUIC, NAT, flood protection |
| `netdb`, `reputation` | DHT, routers, scores |
| `tunnel`, `session` | Onion tunnels, sessions |
| `vnet`, `osnet` | IP traffic, the mode without a driver, and everything that differs per system |
| `store`, `backup` | Encrypted database with audit log, backup and restore |
| `node` | Ties everything together, and measures integrity |
| `control`, `cli`, `i18n` | API, GUI with themes, MCP, command line, translations |
| `tools/build`, `.github` | Reproducible packages and releases |

Adding a language takes one JSON file in `internal/i18n/lang` and one line in `i18n.go`.

## Improvements, in order of value

1. **An independent review**, because so far only the maker has checked it. Start with `tunnel/build.go`, `session/session.go` and `cryptox`. More important than any feature.
2. **A public testnet on real machines**, including Windows, macOS and BSD. It is not active yet.
3. **Encrypted lease sets**, so DHT nodes cannot see which destinations exist. That needs keys that can be blinded, and there is no post-quantum standard for that yet.
4. **Delay and mixing** for traffic that is not in a hurry.
5. **Disguised traffic** that looks like ordinary HTTP/3.
6. **Batches in the TUN layer** for more speed.
7. **A gateway on Windows, macOS and BSD**, now only on Linux.
