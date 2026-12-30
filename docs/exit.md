# Exit: to and from the regular internet

## All your traffic through the network

```sh
dwaalspoor-vpn mode full
dwaalspoor-vpn leaktest
```

In the GUI it is a switch on *Overview*. Go back with `dwaalspoor-vpn mode split`. The node restarts by itself for this.

All traffic and all DNS questions now go through an exit. The website sees the IP address of the exit, and the exit does not see who you are. Your own home network stays reachable.

- **The exit can read what is not encrypted.** Use https, as on public wifi.
- **Choosing an exit**: `mode` shows which ones there are. `dwaalspoor-vpn mode --exit <hash>` pins one, `--exit auto` lets the node choose. This works at once, without a restart.
- **Kill switch**: if the node crashes or restarts, you have no internet instead of a leak. If you stop it yourself, everything goes back to normal. If you cannot get online after a crash, run `sudo dwaalspoor-vpn cleanup`. See [what it does per system](#the-kill-switch-per-system).
- **Ping** to the regular internet does not work: exits forward only TCP and UDP.
- **Being anonymous is more than your IP address.** If you log in, the website knows who you are. Cookies and your browser fingerprint count too.

## The leak test

`dwaalspoor-vpn leaktest`, or the button on *Overview*, sends a packet the way an ordinary program does. Other nodes tell which address they saw. It also checks whether a DNS question goes through the tunnel. No third-party website is involved.

| Result | Meaning |
|---|---|
| Your own address stays hidden | Good |
| There is a leak, or websites see your own address | The lines below it say whether it is IPv4, IPv6 or DNS. In `split` mode this is expected |
| Not clear | No answer came, for example because there is no exit yet |

It tests this computer at this moment. It does not see a browser that gives away your address itself, for example through an extension or WebRTC.

## Your own node as an exit

If you have a server, you can use it as an exit without opening it to strangers. On the server:

```sh
sudo dwaalspoor-vpn config set exit.allow laptop.dwaalspoor
sudo dwaalspoor-vpn restart
```

On your laptop:

```sh
dwaalspoor-vpn mode full --exit vps.dwaalspoor
```

Websites then see the address of your server. Nobody else can use it, and the network does not know it as an exit. `laptop.dwaalspoor` is the address that `status` shows on your laptop. The long hash is fine too.

**This makes you less anonymous.** Only you use that address, so whoever knows the server is yours knows it was you. It is useful on untrusted wifi and for your bank. To disappear in the crowd, use a public exit.

## The kill switch per system

| | How | Tested |
|---|---|---|
| Linux | Routing rules that stay when the node disappears, with a refusal behind each of them | yes, also with a hard crash |
| Windows | Filters in the Windows firewall (WFP) that stay until the node runs again or `cleanup` | **only the rules themselves, not yet on real Windows** |
| macOS | Blocking routes below the routes of the tunnel | yes, on real Macs, also with a hard crash, but [not for every release](releases.md#making-a-release). **Not tested: IPv6, and a real exit** |
| FreeBSD, OpenBSD | Blocking routes below the routes of the tunnel | **only the rules themselves, not yet on real BSD** |

What stays open on Linux: private networks, so that your printer and router keep working. DNS is the exception. Questions to a server on your own network are refused too, because that server would see every name you visit. Addresses of `.dwaalspoor` never leave this computer outside the tunnel, also in `split` mode and after a crash.

**On macOS, FreeBSD and OpenBSD the protection is weaker.** Those systems cannot tell the packets of the node from the packets of other programs, so the node makes a route around the tunnel for every router it has a link with. Any program on your computer that connects to such an address goes around the tunnel too, and a stranger who runs a router can use that to find your address. DNS to your own network is not blocked either. The node warns about this at the start. Use Linux or Windows for `full` mode if this matters to you.

So try it first on Windows and BSD: end the process with Task Manager or `kill -9`, and see whether you can still get online. That should fail.

## Running a public exit

**This is off by default, on purpose.** What strangers do through your exit comes from your IP address. Complaints, blocks and questions from the police come to you. This is not legal advice, but it is the usual advice of people who run Tor exits:

- Never run an exit on your home connection.
- Take a separate server at a hosting provider that allows it, and ask in advance.
- Have a working abuse address, and a page on port 80 that explains what is running.
- Use the server for nothing else.

```sh
dwaalspoor-vpn config set exit.enabled true
```

| Setting | Default | |
|---|---|---|
| `exit.block_ports` | `25, 465, 587` | Against spam |
| `exit.block_nets` | empty | Extra networks you refuse |
| `exit.max_flows_per_client` | `256` | Connections per user, over all addresses that they use |
| `exit.hops` | `1` | An exit is public anyway, so few hops gains speed |

Private networks, the machine itself and its own public address are always blocked. Behind NAT that last one is your router at home. So an exit cannot serve as an entrance to your home network.

The exit works entirely in user space. No NAT rules are needed.
