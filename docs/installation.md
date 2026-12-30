# Installation

Everything is on the [page of the newest release](https://github.com/theimpossibleastronaut/dwaalspoor-vpn/releases/latest). You can also [build it yourself](../README.md#building). To help the network with a server, a [container](containers.md) is easiest.

> **The public testnet is not active.** Installing works, but the default reseed server does not introduce you to a network. Use the reseed server or seed of a network you know, or [start one yourself](bootstrap.md).

Every installer starts a service, now and together with the computer. That node also forwards encrypted traffic of others. The Windows installer asks about it first. Elsewhere you switch it off with `config set participate.enabled false`.

## Windows

[Download the installer](https://github.com/theimpossibleastronaut/dwaalspoor-vpn/releases/latest/download/dwaalspoor-vpn-setup.exe) and open it. For a computer with an ARM processor there is [another one](https://github.com/theimpossibleastronaut/dwaalspoor-vpn/releases/latest/download/dwaalspoor-vpn-setup-arm64.exe). It asks what you want: a start together with Windows, the start menu, a shortcut on the desktop, and whether you forward traffic of others. After that the GUI opens, and there you choose your network and your name.

- **"Windows protected your PC"?** The installer has no paid signature. *More info* and *Run anyway* continue. [Check the download](releases.md#checking-a-download) first if you want to be sure.
- **Updating**: open the installer of the new version. Your address, name and settings stay.
- **Removing**: Settings, Apps. It asks whether your address and settings should go too.
- **Without questions**, as administrator: `dwaalspoor-vpn-setup.exe -install -auto -menu -desktop -relay -quiet`. Leave out what you do not want.
- **Commands** are in `C:\Program Files\dwaalspoor-vpn\dwaalspoor-vpn.exe`.
- **Chocolatey**: the package `dwaalspoor-vpn.*.nupkg` is on the page of the release. In the directory where you saved it: `choco install dwaalspoor-vpn --source .`

Did you install an older version by hand in `C:\Program Files\dwaalspoor-vpn`? The installer takes over that node, when its data is in the usual place.

### By hand

1. Unpack the zip in `C:\Program Files\dwaalspoor-vpn`. Unpack it there, and do not move a directory from your downloads: that one keeps its old permissions. `install` refuses a place where others than administrators can change the program, because Windows runs it with all rights.
2. Open a terminal as administrator:

```powershell
.\dwaalspoor-vpn.exe setup
.\dwaalspoor-vpn.exe install
sc start dwaalspoor-vpn
.\dwaalspoor-vpn.exe gui
```

Do you take part as a relay? Then allow the program in Windows Firewall: `dwaalspoor-vpn port` shows the command.

### With or without wintun

The release zip contains `wintun.dll`, the signed driver of WireGuard. If you delete that file, or build without it, the node switches to the mode without a driver by itself. `dwaalspoor-vpn status` shows which one is active.

| `vpn.adapter` | Driver | Administrator | What works |
|---|---|---|---|
| `interface` | yes | yes | Everything, including all internet traffic through an exit (`vpn.mode = "full"`) |
| `loopback` | no | only for the DNS rule | `.dwaalspoor` in every program, on the ports in `vpn.loopback_ports` |
| `none` | no | no | Programs that support a SOCKS5 proxy |

In `loopback`, every name gets its own address in `127.19.0.0/16`. The node listens there and sends the connection through the network. Good to know:

- **Protecting all traffic is not possible without a driver.** That is a limit of Windows, not of this program. So the node refuses to start with `vpn.mode = "full"` and no interface.
- Only ports from the list work. If you need another: `config set vpn.loopback_ports 22,80,443,3000`.
- Use `dwaalspoor-vpn ping`; the ordinary `ping` gets no answer.
- Other users of the same computer can reach these addresses too, just like the proxy.

**Not an administrator?** Use `none` or `loopback` and give your browser this proxy script: `http://127.0.0.1:7657/proxy.pac`. In Windows: Settings, Network & internet, Proxy, Use setup script. Only `.dwaalspoor` then goes through the proxy, the rest stays as it was.

The kill switch on Windows puts rules in the Windows firewall. They stay if the program crashes, until it runs again or you run `dwaalspoor-vpn cleanup`. **This has not been tested on real Windows yet**, so [try it first](exit.md#the-kill-switch-per-system).

## Debian, Ubuntu and Mint

```sh
sudo apt install ./dwaalspoor-vpn_*_amd64.deb
```

It runs now. Open *Dwaalspoor VPN* from the menu of your desktop, or choose your network and name in a terminal:

```sh
sudo dwaalspoor-vpn setup && sudo dwaalspoor-vpn restart
sudo usermod -aG dwaalspoor $USER     # then log in again
dwaalspoor-vpn status
```

Members of the `dwaalspoor` group can use the CLI and GUI without sudo. They can do everything you can: change the settings, and make a backup with all keys in it. So add only people you would give the whole node to. Others can open the GUI from the menu with the password of an administrator.

For clean DNS, `systemd-resolved` is recommended: `sudo apt install systemd-resolved`.

## macOS

[Download the installer](https://github.com/theimpossibleastronaut/dwaalspoor-vpn/releases/latest/download/dwaalspoor-vpn.pkg) and open it. It is for Macs with an Apple chip and with an Intel processor, from macOS 13. After that, open *Dwaalspoor* in Applications, and choose your network and your name.

- **"Apple could not verify"?** The installer has no paid signature. Close the message, go to System Settings, *Privacy & Security*, and choose *Open Anyway* at the bottom. [Check the download](releases.md#checking-a-download) first if you want to be sure.
- **Updating**: open the installer of the new version. Your address, name and settings stay.
- **Removing**: `sudo /Library/dwaalspoor-vpn/install.sh remove`. Your keys and settings stay in `/var/db/dwaalspoor-vpn`.
- **Commands**: open a new terminal, and `dwaalspoor-vpn status` works.
- The administrator who sits at the Mac during the first installation gets into the group `dwaalspoor`, and can use the CLI and GUI without a password. They can do everything with the node, so add only people you would give the whole node to: `sudo dseditgroup -o edit -a NAME -t user dwaalspoor`.
- Programs that read `/etc/resolv.conf` themselves, like `dig`, do not find `.dwaalspoor`. Browsers and other programs do.
- Full mode protects less than on Linux and Windows: see [the kill switch per system](exit.md#the-kill-switch-per-system).

## Other Linux, FreeBSD and OpenBSD

Unpack the `.tar.gz` for your system, and in that directory:

```sh
sudo ./install.sh            # or doas; the same command updates an older version
sudo ./install.sh remove     # your keys and settings stay
```

Linux needs systemd for this. Without it, start `dwaalspoor-vpn run` with your own init system.

OpenBSD: if `resolvd` is running, it can restore `/etc/resolv.conf`; disable it or set `vpn.manage_dns` to `false`.

## Small computers

A node also runs on a Raspberry Pi or another small board with Linux. `uname -m` shows which package you need:

| `uname -m` | Package |
|---|---|
| `aarch64` | `arm64` |
| `armv7l`, `armv6l` | `armhf` |

- **Memory**: count on 128 MB or more in the computer. A node tries to stay under half of it, and rarely needs more than 120 MB. You choose another limit with the variable `GOMEMLIMIT`, for example `GOMEMLIMIT=48MiB`.
- **Storage**: 30 MB for the program.
- **The kernel needs TUN** for the network interface, and so for the [gateway](home-network.md#the-gateway). Some boards come without it. Such a node can still forward traffic of others: `dwaalspoor-vpn run --no-tun`.

**Not tested on real 32-bit boards**, only in an emulator. Do you have one? Tell us how it went.

## Arch Linux and CachyOS

```sh
cd packaging/arch && makepkg -si
sudo dwaalspoor-vpn setup
sudo systemctl enable --now dwaalspoor-vpn
```

Do you use NetworkManager without systemd-resolved? Then NetworkManager keeps rewriting `/etc/resolv.conf`. Enable systemd-resolved:

```sh
sudo systemctl enable --now systemd-resolved
sudo ln -sf /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf
```

## WSL

WSL2 works like ordinary Linux. There are two ways:

- **Only in WSL**: install the deb package in your distribution. Programs in WSL see `.dwaalspoor`, Windows does not.
- **For both**: run the Windows version. To let WSL use it too, put the line `networkingMode=mirrored` and optionally `dnsTunneling=true` under `[wsl2]` in `%UserProfile%\.wslconfig`, then run `wsl --shutdown`.

Do not run both in `full` mode at once, because traffic then goes through a tunnel inside a tunnel.

## Port forwarding

By default the node asks your router for an open port through UPnP. If you switch `listen.upnp` off, you arrange that yourself:

```sh
dwaalspoor-vpn port            # what to fill in on your router
dwaalspoor-vpn port --check    # let other nodes test whether it works
```

The GUI shows the same on Overview, with a Check button. The node picks a random UDP port once and keeps it, also after a restart. If another program takes that port, the node reports it and temporarily uses another, without forgetting the real one.

The check asks three nodes to have someone else knock on your door, from an address your router has never seen. The majority decides, so one liar or one bad connection does not matter.

The traffic light at the bottom left of the GUI:

- **Green**: others reach you directly.
- **Orange**: it works, but through others (NAT), you are only a client, or the node is still busy.
- **Red**: nobody can reach you, there are too few nodes, or the node is not running.

## Without root

```sh
dwaalspoor-vpn init --no-tun --seed 'host:4567#hash'
dwaalspoor-vpn run
curl --socks5-hostname 127.0.0.1:7650 http://marty.dwaalspoor/
```

Use `--socks5-hostname` and not `--socks5`: with the second, curl looks the name up itself, outside the network.

## Without questions

`setup` asks questions, `init` does not. Useful for scripts:

```sh
dwaalspoor-vpn init --reseed seeds.example.org --name marty --family auto
dwaalspoor-vpn init --seed 'host:4567#hash'     # directly, without a reseed server
```

A reseed server is asked only when you set no seeds yourself and no known node answers. If your node has IPv4 and IPv6 but knows no nodes on one of them, it asks at most once a week. The server then sees your IP address. You may leave it empty: `config set network.reseed ''`.

## A small network

By default a node builds nothing while there are fewer than 4 others. If you are just starting, you may lower that yourself. It works at once, without a restart:

```sh
dwaalspoor-vpn config set network.min_nodes 2
```

In the GUI the error message has a *Run anyway* button that fills in the right number.

- **Do this on every node you use yourself**, including those that run your services. A node that only forwards does not need it.
- **Count the other nodes, not yourself.** A node with `participate.enabled = false` forwards nothing and does not count for others. If you use such a node in a network of three, set it to 1 everywhere.
- **Tunnels get shorter** if there are too few nodes or networks. Two relays of the same owner still never end up in one tunnel. `status` shows how many relays you really have.
- **Everything stays encrypted, but you are not anonymous.** With so few nodes, anyone can work out who talks to whom by elimination. `status` and the GUI keep saying so.

When the network grows, new tunnels get longer again by themselves. Then set `network.min_nodes` back to 4.

## Only IPv4 or only IPv6

```sh
dwaalspoor-vpn config set listen.family ipv6     # or ipv4, or auto
```

This is about how nodes reach each other, not about what you do inside the tunnel. `auto` is almost always best: a node with both can connect nodes with only IPv4 and nodes with only IPv6. Routes are chosen so that each relay can reach the next.

Be careful with `ipv6`: UPnP then does nothing. Many home routers block incoming IPv6, so you have to allow the port there yourself. `dwaalspoor-vpn port` shows which one.

## Autocomplete

The Debian and Arch packages take care of this. Otherwise:

```sh
source <(dwaalspoor-vpn completion bash)                       # bash
dwaalspoor-vpn completion zsh > "${fpath[1]}/_dwaalspoor-vpn"  # zsh
dwaalspoor-vpn completion fish > ~/.config/fish/completions/dwaalspoor-vpn.fish
dwaalspoor-vpn completion powershell | Out-String | Invoke-Expression
```

## Settings

Everything is in `config.toml`, with an explanation at every line. `dwaalspoor-vpn config path` shows where. Change it by hand, in the GUI, or with:

```sh
dwaalspoor-vpn config set participate.bandwidth_mbit 25   # works at once
dwaalspoor-vpn config set participate.enabled false       # after a restart
dwaalspoor-vpn restart
```

| Setting | Default | |
|---|---|---|
| `participate.enabled` | `true` | Forward traffic of others |
| `participate.bandwidth_mbit` | `10` | How much you give away |
| `participate.max_tunnels` | `4000` | Room for how many tunnels of others. A tunnel costs about 2 kB. Up to version 0.3 this was 1000 |
| `tunnels.inbound_hops`, `tunnels.outbound_hops` | `3` | Relays per tunnel, 0 to 6 |
| `tunnels.count` | `2` | Parallel tunnels per direction |
| `tunnels.cover_traffic` | `true` | Dummy traffic |
| `network.reseed` | `dwaalspoor.theimpossibleastronaut.com` | Who introduces you to the network. The default is not active yet |
| `network.min_nodes` | `4` | The minimum number of other nodes. Lower: see [A small network](#a-small-network) |
| `listen.family` | `auto` | `auto`, `ipv4` or `ipv6` |
| `listen.port` | `0` | 0 picks a random port and remembers it |
| `listen.upnp` | `true` | Open the port through UPnP or NAT-PMP. Off: see [Port forwarding](#port-forwarding) |
| `vpn.adapter` | `auto` | `interface`, `loopback` or `none`, see [With or without wintun](#with-or-without-wintun). `loopback` works on Windows and Linux |
| `vpn.loopback_ports` | 14 well-known ports | Ports that work in `loopback` |
| `vpn.mode` | `split` | `split`: only `.dwaalspoor`. `full`: everything. Easier: `dwaalspoor-vpn mode full` |
| `vpn.exit` | `auto` | A public exit (hash) or a [node of your own](exit.md#your-own-node-as-an-exit) (name). Works at once |
| `vpn.kill_switch` | `true` | In `full`: no internet rather than a leak. See [what it does per system](exit.md#the-kill-switch-per-system) |
| `gateway.enabled` | `false` | TV and phone come along, see [Home network](home-network.md#the-gateway) |
| `lan.share`, `lan.allow`, `lan.reach` | empty | Reach your home network from outside, see [Home from anywhere](home-network.md#home-from-anywhere) |
| `exit.allow` | empty | Who may use this node as an exit, without making it public |
| `vpn.identity` | `ephemeral` | A new sender address at every start |
| `storage.keep_days`, `storage.keep_rows` | `7`, `50000` | Logs and statistics. The limit reached first counts |
| `storage.audit_days` | `365` | How long the [audit log](agents.md#the-audit-log) is kept. 0 is forever |
| `mcp.scopes` | everything except `fetch` | What [AI agents](agents.md#scopes) may do |
| `network.psk` | empty | Shared secret: turns it into a closed network. Take at least 20 random characters, because whoever one of you connects to can try to guess it |
| `node.update_check` | `true` | Look for [new versions](#new-versions) once a day. Works at once |
| `node.language` | `en` | `en`, `nl` or `de`. `auto` follows your system or browser. For one command: `--lang nl` or `DWAALSPOOR_LANG=nl` |
| `network.lan_discovery` | `false` | Find nodes on your own network |

## New versions

Once a day the node asks GitHub for the number of the newest release. Is there a newer one than yours? Then the GUI, `dwaalspoor-vpn status` and the log say so. It downloads and installs nothing: you decide, and you can [check the download](releases.md#checking-a-download) first.

GitHub learns that somebody asks about this program. If your network has a [public exit](exit.md), the question goes through it. If you chose an exit yourself, it goes through that one or not at all. Otherwise it goes like the traffic of your other programs, and in `split` mode GitHub then sees your IP address. You do not want that? Switch it off, and look yourself whenever you like:

```sh
dwaalspoor-vpn config set node.update_check false
dwaalspoor-vpn version --check
```

## Where are the keys?

In the data directory: `/var/lib/dwaalspoor-vpn` (system service), `~/.config/dwaalspoor-vpn` (ordinary user), `C:\ProgramData\dwaalspoor-vpn` or `/var/db/dwaalspoor-vpn` (macOS and BSD).

`node.db` is the encrypted database with your identity, `storage.key` its key. **Whoever has both is you**, and without those two you lose your address and your name. So make a backup with `dwaalspoor-vpn backup`, see [Backup and restore](backup.md).

Do you not want the key on the same disk? Pass a passphrase in `DWAALSPOOR_PASSPHRASE`, from the very first start. Then `storage.key` is not needed.
