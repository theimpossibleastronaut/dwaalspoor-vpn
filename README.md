# dwaalspoor-vpn

[![ci](https://github.com/theimpossibleastronaut/dwaalspoor-vpn/actions/workflows/ci.yml/badge.svg)](https://github.com/theimpossibleastronaut/dwaalspoor-vpn/actions/workflows/ci.yml) [![security](https://github.com/theimpossibleastronaut/dwaalspoor-vpn/actions/workflows/security.yml/badge.svg)](https://github.com/theimpossibleastronaut/dwaalspoor-vpn/actions/workflows/security.yml)

An anonymous VPN that builds itself. Nodes find each other, build tunnels through each other, and give services an address that does not reveal where they run: `marty.dwaalspoor`.

One binary is client, relay, server, seed, GUI and toolbox at once. Written in Go, without cgo.

> [!WARNING]
> **Work in progress.** This is version 0.5.0. Anything can still change, including the protocol.
>
> **The public testnet is not active.** The default reseed server, `dwaalspoor.theimpossibleastronaut.com`, does not introduce you to a network right now. To try the program, run [a network on your own computer](#quick-start) or [start one yourself](docs/bootstrap.md).
>
> **Do not rely on it for your safety.** The protocol is new and has not been reviewed by independent experts. A small network also gives little anonymity: with ten nodes there is not much of a crowd to disappear in.

## What it does

- **Everything goes through onion tunnels**, as in i2p: incoming and outgoing over separate routes, with a configurable number of hops (0 to 6).
- **Post-quantum encryption**: ML-KEM-1024 and ML-DSA-65, always together with X25519 and Ed25519. An attacker has to break both.
- **Transparent to programs** through a network interface. It also works without a driver: every name then gets an address that exists only on your own computer. Or without any privileges, with a SOCKS5 proxy.
- **Only `.dwaalspoor`, or all your traffic**: one switch, with a kill switch and a leak test that shows which address others see.
- **Your whole home**: one Linux computer as the gateway for your TV and phone.
- **Home from anywhere**: reach your own network on the road, without opening a port. You can also use your own server as an exit.
- **Names**: `name.dwaalspoor`, `name.net.dwaalspoor` and `sub.name.dwaalspoor` point to the same hash.
- **Nothing local is reachable** until you expose it yourself.
- **IPv4, IPv6 or both.** Nodes with different protocols and different versions form one network together.
- **Reputation per node**, based on your own experience, age, reachability and the opinion of others.
- **Made for bad connections**: a download survives failing relays, a sleeping laptop and a change of network.
- **No connection rather than false security**: with fewer than 4 other nodes it stops with a clear error, unless you accept a small network.
- **GUI, CLI and help** in English by default, also in Dutch and German, with [themes](docs/themes.md). Logs are in English.
- **MCP server** for AI agents: they can do almost everything except make you less anonymous, and every action is in an audit log that an agent cannot erase.
- **Backup** of your address, name and settings in one encrypted file.
- **Network integrity** on the dashboard: do packets come back whole, are the nodes well spread, is anyone cheating?

## Screenshots

From a test network on one computer.

**Overview**: your address, the route through the relays you chose, and the traffic. The other side picks its own relays, so that part stays dotted.

![Overview page with address, tunnel mode, leak test, route and throughput chart](docs/images/overview.png)

**[Audit log](docs/agents.md#the-audit-log)**: what an AI agent did, with undo. At the top it tried to change its own rights, and was refused.

![Audit log with actions of an agent, one of them refused](docs/images/audit-log.png)

**[Services](docs/services.md)**: nothing is reachable until you add it, for everyone or only for people you name.

![Services page with four exposed services and the form to add one](docs/images/services.png)

**[Trace](docs/troubleshooting.md#ping-and-trace)**: how fast each of your relays is. Here in the light [theme](docs/themes.md).

![Tools page with a trace through two relays to marty.dwaalspoor](docs/images/trace.png)

## Install

> No network of your own to join yet? The public testnet is not active, so the program then has nothing to connect to. See [Quick start](#quick-start).

**Windows**: [download the installer](https://github.com/theimpossibleastronaut/dwaalspoor-vpn/releases/latest/download/dwaalspoor-vpn-setup.exe) and open it. Does Windows not know the program? Choose *More info*, *Run anyway*.

**macOS** (Apple chip and Intel): [download the installer](https://github.com/theimpossibleastronaut/dwaalspoor-vpn/releases/latest/download/dwaalspoor-vpn.pkg) and open it. Does macOS stop it? Go to System Settings, *Privacy & Security*, and choose *Open Anyway*.

**Debian, Ubuntu, Mint, Raspberry Pi OS**: [download the `.deb`](https://github.com/theimpossibleastronaut/dwaalspoor-vpn/releases/latest) for your computer (`armhf` is for [small ones](docs/installation.md#small-computers)), and then:

```sh
sudo apt install ./dwaalspoor-vpn_*.deb
```

**Other Linux, FreeBSD, OpenBSD**: [download the `.tar.gz`](https://github.com/theimpossibleastronaut/dwaalspoor-vpn/releases/latest), unpack it, and in that directory:

```sh
sudo ./install.sh
```

Then open *Dwaalspoor* from the menu, or from Applications, and fill in the reseed server of your network in Settings. To update, do the same with the new version: the program tells you when there is one.

**A server that helps the network**, with Docker:

```sh
docker run -d --name dwaalspoor --restart unless-stopped -p 4567:4567/udp \
  -v dwaalspoor:/home/nonroot ghcr.io/theimpossibleastronaut/dwaalspoor-vpn
```

More: [Installation](docs/installation.md), [Containers](docs/containers.md).

## Quick start

As long as there is no public testnet, start with a complete network on your own computer (Linux, no root needed):

```sh
git clone https://github.com/theimpossibleastronaut/dwaalspoor-vpn
cd dwaalspoor-vpn
go run ./tools/build linux/amd64
scripts/lab.sh start
scripts/lab.sh cli client status
scripts/lab.sh stop
```

To join a real network you need its reseed server or a seed:

```sh
dwaalspoor-vpn setup       # a few questions
sudo dwaalspoor-vpn run
dwaalspoor-vpn status
dwaalspoor-vpn gui
```

The wizard suggests the default reseed server, which is not active. Enter the one of your own network instead. See [Starting a new network](docs/bootstrap.md).

**You need at least 4 other nodes**, the seed included. With fewer, anyone can work out who talks to whom by elimination. The node then builds no tunnels, reports an error, and continues by itself once there are enough. To start with fewer anyway, see [A small network](docs/installation.md#a-small-network). For a tunnel, nodes on one server count as one: 3 hops need 3 different networks.

## Building

You need Go 1.21 or newer; Go fetches the exact version in `go.mod` by itself. Nothing else, not even for other platforms.

```sh
go run ./tools/build                   # everything: Linux, Windows, macOS, FreeBSD, OpenBSD
go run ./tools/build linux/amd64       # only this platform
go run ./tools/build -wintun           # including the driver for Windows
go test ./...                          # tests, with networks of 5 to 12 nodes
```

Builds are reproducible, so you can check a release without trusting anyone. See [Releases](docs/releases.md).

## Documentation

| | |
|---|---|
| [Installation](docs/installation.md) | Windows, macOS, Debian, Arch and CachyOS, WSL, FreeBSD, OpenBSD, all settings |
| [Containers](docs/containers.md) | A node on a server with Docker or Podman |
| [Exposing services](docs/services.md) | Caddy and IRC, only on dwaalspoor or mixed with the regular internet |
| [Exit](docs/exit.md) | All your traffic through the network, the leak test, the kill switch, and running an exit |
| [Home network](docs/home-network.md) | Bring your TV and phone along, and reach your own network from outside |
| [Backup and restore](docs/backup.md) | Keep your address safe, and move to another computer |
| [AI agents](docs/agents.md) | The MCP server, the audit log and the limits |
| [Architecture](docs/architecture.md) | How it works, why, and what it cannot do |
| [Starting a new network](docs/bootstrap.md) | Bootstrap nodes and a reseed server on one machine |
| [Themes](docs/themes.md) | Choosing one, and making your own |
| [Releases](docs/releases.md) | Building, verifying and publishing |
| [Troubleshooting](docs/troubleshooting.md) | Pitfalls and solutions |

## What has been tested

| | Linux | Windows | macOS | FreeBSD, OpenBSD |
|---|---|---|---|---|
| Build and static checks | yes | yes | yes | yes |
| Unit and network tests | yes, also with the race detector and as a 32-bit program. **32-bit ARM: only started in an emulator, not on a real one** | yes, in Wine | yes | no |
| Joining as a node, opening a site, port check | yes | yes, in Wine | no | no |
| Without a driver (`loopback`) | yes | yes, in Wine. **Not tested: connecting `.dwaalspoor` to the DNS of Windows** | does not work there | does not work there |
| Attacks on the network | yes | no | no | no |
| Network interface, DNS, exit, kill switch, NAT, leak test | yes, in network namespaces | **no**. Of the kill switch, only the rules are tested | interface, DNS and kill switch: yes, on real Macs, with IPv4. **With an exit: no** | **no, never started** |
| Gateway, own exit, home from anywhere | yes, in network namespaces | no gateway there, the rest: **no** | no gateway there, the rest: **no** | no gateway there, the rest: **no** |
| IPv6: between nodes and on the network interface | yes, in a virtual machine | no | no | no |
| Installer: first time, update, remove | yes, the `.deb` and `install.sh` with systemd | yes, on real Windows, also through Chocolatey. **Not tested: clicking through it by hand** | yes, on real Macs with both kinds of processor. **Not tested: clicking through it by hand** | no |
| Bootstrap nodes | yes, with systemd in a virtual machine | no | no | no |
| Container | yes, two nodes in Docker | no | no | no |
| Together with older versions in one network | yes | no | no | no |
| Backup, restore, audit log, restart and fallback | yes, also as a system service and when updating from 0.2.1 | yes, in Wine | no | no |
| UPnP and NAT-PMP | against a simulated router | against a simulated router | against a simulated router | no |

Wine imitates Windows on Linux. That finds many bugs, but it is not real Windows. For these tests, one part of Go's network code that Wine does not support was left out. So expect teething problems on Windows, macOS and BSD.

The tests on real Macs are started by hand, so not every release went through them. The last time was on 30 December 2026.

## Contributing

Two principles decide what gets in:

- **KISS**: keep it simple. Choose the plainest solution that works, and add no option, layer or dependency before something needs it.
- **DRY**: don't repeat yourself. Every fact and every piece of logic lives in one place. Reuse what is there, and link to documentation instead of copying it.

Documentation, code comments and commit messages are in English. Run `gofmt`, `go vet ./...` and `go test ./...` before you open a pull request. GitHub Actions also scans every push for leaked secrets (gitleaks), known vulnerabilities (govulncheck) and mistakes in the code (CodeQL).

## License

[MIT](LICENSE). The software it builds on is listed in [THIRD_PARTY.md](THIRD_PARTY.md).
