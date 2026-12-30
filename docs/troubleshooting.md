# Troubleshooting

Always start with `dwaalspoor-vpn status` and `dwaalspoor-vpn logs --level warn`.

| What you see | Cause | Solution |
|---|---|---|
| `No other nodes, and no seed is set` | Your node knows nobody | `config set network.seeds 'host:4567#hash'` |
| `Too few nodes: 3 available, at least 4 needed` | In such a small network anyone can guess who you are, so the node builds nothing | Start more nodes, on other computers. It continues by itself. To run anyway, use [`network.min_nodes`](installation.md#a-small-network). If a node fails, the rest notices after about half a minute |
| `Enough nodes, but in only 1 different networks` | The other nodes are at the same provider or on one server, and then count as one. Only nodes that yours had contact with count | Wait for others, or accept a [small network](installation.md#a-small-network) |
| `The reseed server … did not help` | It is the default one, and the public testnet is not active. Or it is unreachable, or belongs to another network | Use the reseed server of your own network. `dwaalspoor-vpn reseed check <host>` says what is wrong |
| Only IPv4, and not a single seed answers | The seeds have only IPv6 | Use a network with IPv6, or ask the operator for a seed with IPv4 |
| Ordinary `ping` gets no answer | Nothing comes in from outside that you do not open yourself | `dwaalspoor-vpn ping` |
| `No connection to any node yet` | Seed unreachable, or a different `network.id`, `network.psk` or `identity_pow_bits` | Those three must be the same everywhere. Check that UDP is open on the seed |
| `not enough suitable relays known yet` | Fewer nodes than hops. Use at least one node more than the number of hops. Relays from the same /16 network do not end up in one tunnel | More nodes, or fewer hops |
| Seed: `another router answered` | The hash after `#` is no longer right, or someone is in between | Ask the operator for the right line |
| Name stays `being registered` | There are no tunnels yet, or too few reachable nodes | Wait for `connected` |
| Name is `taken by someone else` | Someone else was first | Choose another. Your hash always works |
| Browser searches for `marty.dwaalspoor` instead of opening it | The browser does not know the TLD | Type `http://` in front. Firefox: set `browser.fixup.domainsuffixwhitelist.dwaalspoor` to `true` |
| `curl` works, the browser does not | The browser uses its own DNS (DNS over HTTPS) | Switch that off, or make an exception for `dwaalspoor` |
| `.dwaalspoor` works for a moment and then stops | NetworkManager or `resolvd` overwrites `/etc/resolv.conf` | Use systemd-resolved, see [Installation](installation.md) |
| `cannot prove that it is your node` | You updated the program and the old node is still running, or something else took the port of the node | Restart the service. If that does not help: `ss -ltnp` shows who listens on port 7657 |
| `belongs to another user of this computer` | The data directory was made by somebody else, who could then read the keys | Look at what is in it and remove it. On Windows, when you made it yourself without administrator rights: run `install` once as administrator |
| `can be changed by others than the administrator` | `install` found the program in a place where other users can replace it | Put it in `/usr/local/bin` or `C:\Program Files\dwaalspoor-vpn` and run `install` from there |
| `it says that it is in another network` | A router announces an address in one network and connects from another. The node looks for it at the announced address | Do nothing. Is it your own node, with two internet connections? Then set `listen.bind` |
| A name that used to work gives no address in `full` mode | It points to a private address. Websites could use that to reach your devices | Use the IP address |
| No internet after a crash | The kill switch is doing its job | `sudo dwaalspoor-vpn cleanup` |
| `mode full`, and no internet | There is no public exit in your network | `dwaalspoor-vpn mode` shows them. None? Use [your own node](exit.md#your-own-node-as-an-exit), or go back with `mode split` |
| Leak test: there is a leak | Another VPN, or a rule that goes before ours | Switch the other VPN off. On Linux `ip rule` shows what has priority |
| TV behind the gateway has no internet | The firewall, or a changed address | See [The gateway](home-network.md#the-gateway) |
| TV behind the gateway shows your own address | IPv6 goes around the gateway, or the node is in `split` | Switch IPv6 off on the TV, and choose `mode full` |
| Home network not reachable from your laptop | Your laptop is not in `lan.allow`, or you are somewhere with the same address range | `dwaalspoor-vpn lan list` on both. With equal ranges: `--as` |
| "Windows protected your PC" | The installer has no paid signature, so Windows does not know it | [Check the download](releases.md#checking-a-download), then *More info*, *Run anyway* |
| "Apple could not verify" the installer | It has no paid signature, so macOS does not know it | [Check the download](releases.md#checking-a-download), then System Settings, *Privacy & Security*, *Open Anyway* |
| The menu of Linux opens nothing | You are not in the group `dwaalspoor`, and there is no `pkexec` to ask for a password | `sudo usermod -aG dwaalspoor $USER`, then log in again |
| `/dev/net/tun does not exist` | Container or bare kernel | `sudo modprobe tun`, or `vpn.adapter` on `loopback` or `none` |
| Traffic light stays orange | You are behind NAT. Everything works, but connecting takes longer | `dwaalspoor-vpn port --check`, see [Port forwarding](installation.md#port-forwarding) |
| Port is forwarded and still closed | TCP instead of UDP, another local address, a firewall, or your provider shares an IP address (CGNAT) | The check goes through these points with you |
| Windows without driver: name not found | The DNS rule needs administrator rights | Start as administrator, or use the [proxy script](installation.md#with-or-without-wintun) |
| `loopback mode: listen ... :53` | Something else occupies port 53, such as Internet Connection Sharing | Switch that off, or set `vpn.adapter` to `none` |
| Service: `target does not answer` | Your program does not listen on that address | `ss -ltnp`. Mind the difference between `127.0.0.1` and `[::1]` |
| Caddy or IRC gives errors at once | PROXY protocol is on at only one side | Both sides on, or both off |
| Someone you know is refused despite `--allow` | They connect with a changing address | See [Only for people you know](services.md#only-for-people-you-know) |
| `node.db is in use` | A node with this directory is already running | `dwaalspoor-vpn status`, or another `--dir` |
| `unknown setting` after going back to an older version | A newer version put a line in `config.toml` that the old one does not know | Remove that one line |
| After a restart a setting has its old value again | The node could not start with it and put it back | `dwaalspoor-vpn audit` gives the reason |
| A setting changed and it was not you | An agent, or someone else with access | `dwaalspoor-vpn audit` says who. `audit undo <id>` puts it back |
| `Someone or something changed the audit log` | A damaged disk, or someone with the key of the database | Make a backup, check your disk and who is administrator |
| Visitors sometimes see an empty or different service | Two computers run with the same backup | Switch one off, see [Backup](backup.md#pitfalls) |
| `wrong passphrase, or the file is damaged` | From the outside these look the same | Mind capitals. Spaces at the start and end do not count |
| `BUG, please report this` in the log | A bug in this program, hit by a message from outside. The node keeps running | [Report](https://github.com/theimpossibleastronaut/dwaalspoor-vpn/issues) the line, with the version |
| `a relay is busy and asks for proof of work` | Relays are full, or someone is attacking them. Your node does the work and tries again | Do nothing. If you run relays yourself, raise `participate.max_tunnels` |
| Slow | More hops, a slow relay, or a small path MTU that sends cells over a stream | Fewer hops, or `dwaalspoor-vpn trace <name>` to see where it is |
| `outside its validity`, `from the future` | The clock is off by more than 5 minutes | Switch time synchronisation on |

## Ping and trace

```sh
dwaalspoor-vpn ping marty.dwaalspoor
dwaalspoor-vpn trace marty.dwaalspoor
```

Both go through tunnels, so the other side does not know who is pinging. `trace` builds a throwaway tunnel and measures every relay in it. Nobody can see the relays of the other side. That is not a shortcoming of the tool, it is the whole idea.

## Testing everything at once on Linux

```sh
go build -o dist/dwaalspoor-vpn ./cmd/dwaalspoor-vpn
go test -c -o /tmp/node.test ./internal/node
sudo python3 scripts/netns-test.py dist/dwaalspoor-vpn /tmp/node.test
```

This uses network namespaces to imitate a network with a router that does NAT, an exit and an "internet", and also checks for leaks.
