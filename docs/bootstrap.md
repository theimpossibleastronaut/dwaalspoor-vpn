# Starting a new network

Newcomers know nobody. That is why a network needs two things:

- **Bootstrap nodes** (seeds): ordinary nodes at a fixed address that introduce newcomers to others.
- **A reseed server**: a website with one small file that says where those seeds are. If a seed moves, you change only that file.

Below is how to put both on one Linux server. `seeds.example.org` stands for your own host name.

> **One server is not an anonymous network yet.** However many nodes run on it, they have the same owner and therefore count as one. The default of 3 hops needs nodes in at least 3 different networks (IPv4 /16, IPv6 /32), and 4 other nodes in total. Your server introduces people; they make the network together.

## What you need

- A server with Debian, Ubuntu or Arch, and a public IPv6 network. Almost every VPS has a /64.
- The dwaalspoor-vpn package, installed as described in [Installation](installation.md). It starts an ordinary node, which you do not need here: `sudo systemctl disable --now dwaalspoor-vpn`.
- Caddy, or another web server with HTTPS.
- Two DNS records for `seeds.example.org`: `AAAA` to your server, and `A` if it also has IPv4.

## Step 1: the nodes

```sh
cd /usr/share/dwaalspoor-vpn/bootstrap     # or packaging/bootstrap in the source code
sudo ./bootstrap.sh add 4
```

This picks four random addresses in your /64 and makes a node for each that uses only IPv6. At the end it prints the seed lines and the firewall rules you need.

To choose the addresses yourself, pass them: `add 2a01:db8:1:2::53`. An IPv4 address is fine too.

**Add one with IPv4 if you can.** Someone with only IPv4 at home cannot reach a seed with only IPv6, and so cannot get in:

```sh
sudo ./bootstrap.sh add 203.0.113.5
```

Nodes with both protocols hold the network together: they connect those with only IPv4 to those with only IPv6. They come by themselves, because almost every home connection with IPv6 also has IPv4.

How they are separated from each other:

| | |
|---|---|
| User and directory | Every node has its own user and reads nothing of the others |
| Address | Every node uses only its own address. The server itself does not use those addresses |
| System | No privileges, no write access outside its own directory, no view of other processes |
| Network | No access to private addresses behind the server |
| Usage | At most 512 MB of memory per node, and priority for the rest of the server |

They do share the same kernel and the same owner. More than 6 nodes on one server is pointless: others remember at most 6 from the same network.

## Step 2: the website

```sh
sudo ./bootstrap.sh publish /srv/dwaalspoor
```

This writes two files:

- `/.well-known/dwaalspoor.json`, which the program reads;
- `index.html`, with an explanation for people. The links go to the newest release on GitHub.

The page says that the project is a work in progress and that the public testnet is not active. Change that text in `site/index.html` when it no longer applies.

Put your own host name in the `Caddyfile` from the same directory, add it to your Caddy configuration and reload:

```sh
sudo cp Caddyfile /etc/caddy/dwaalspoor.caddy
echo 'import dwaalspoor.caddy' | sudo tee -a /etc/caddy/Caddyfile
sudo systemctl reload caddy
```

If the website runs on another server, copy the directory `/srv/dwaalspoor` there.

## Step 3: checking

From **another** computer:

```sh
dwaalspoor-vpn reseed check seeds.example.org
dwaalspoor-vpn setup
```

Enter `seeds.example.org` when the wizard asks for the reseed server.

If you are the first, your node reports "Too few nodes" or "Enough nodes, but in only 1 different networks". That is correct. To start anyway, accept [a small network](installation.md#a-small-network) on your own computers. The bootstrap nodes themselves do not need that to help others.

## Maintenance

```sh
sudo ./bootstrap.sh list              # are they running, and their seed lines
sudo ./bootstrap.sh cli 1 status      # a command for node 1
sudo ./bootstrap.sh cli 1 port --check
sudo ./bootstrap.sh remove 3          # gone, identity and all
journalctl -u 'dwaalspoor-seed@*' -f
```

After `add` or `remove`, always run `publish` again.

To install a new version, update the package and restart the nodes one by one with `systemctl restart dwaalspoor-seed@1`.

## Pitfalls

- **The firewall of your provider** is separate from the one on your server. Allow UDP on port 4567 to all addresses.
- **Make a backup** of `/var/lib/dwaalspoor-seeds`. Without that directory your seeds get a new identity and you have to publish again.
- **A separate network of your own?** Put `NETWORK_ID=mynet` in front of `add`. Newcomers get that name from the reseed server through the wizard.
- **Do not enable an access log** on the website. It becomes a list of who takes part.
- **Whoever runs the reseed server has power over newcomers.** They can send them to a fake network. So secure the domain and the server well. Existing nodes are not affected: they ask it something only when they can no longer reach anyone.
