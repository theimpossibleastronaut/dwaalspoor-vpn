# Containers

The easiest way to help a network: a node that only forwards encrypted traffic of others. It needs no rights on your server and touches none of its network settings.

```sh
docker run -d --name dwaalspoor --restart unless-stopped -p 4567:4567/udp \
  -v dwaalspoor:/home/nonroot ghcr.io/theimpossibleastronaut/dwaalspoor-vpn
docker exec dwaalspoor dwaalspoor-vpn status
```

Podman understands the same commands. Or with [`compose.yaml`](../compose.yaml), which also closes everything the node does not need:

```sh
docker compose up -d
docker compose exec node dwaalspoor-vpn status
```

`docker compose up -d --build` builds the image from the source code instead.

**Open UDP port 4567** in the firewall of your server and of your provider. `docker exec dwaalspoor dwaalspoor-vpn port --check` tells whether others get through.

## Settings

> The public testnet is not active, so the node does not find a network by itself yet. Tell it which one is yours.

```sh
docker exec dwaalspoor dwaalspoor-vpn config set network.reseed seeds.example.org
docker exec dwaalspoor dwaalspoor-vpn config set participate.bandwidth_mbit 50
docker exec dwaalspoor dwaalspoor-vpn restart
```

They are kept in the volume, together with the keys of the node. **Whoever has the volume is your node.** Its good name with others grows with its age, so keep the volume when you update.

[All settings](installation.md#settings) work, except the network interface: the container uses `--no-tun`. The GUI only listens inside the container. Use the commands.

## How many nodes?

One per server. Nodes on one server, and even those in one range of a provider, count as one: a second container there gives more bandwidth, but nobody becomes more anonymous. The same node somewhere else, at another provider, does help.

## IPv6

Docker gives containers no IPv6 by default. Does your server have it? Then let the node use the network of the server itself: replace `-p 4567:4567/udp` by `--network host`, or in `compose.yaml` the lines with `ports` by `network_mode: host`. Others can then find it over both protocols.

## Updating

`dwaalspoor-vpn status` says when there is a [new version](installation.md#new-versions).

```sh
docker compose pull && docker compose up -d
```

The programs in the image are the ones from the [release](releases.md), bit for bit. To check where an image comes from:

```sh
gh attestation verify oci://ghcr.io/theimpossibleastronaut/dwaalspoor-vpn:latest --repo theimpossibleastronaut/dwaalspoor-vpn
```
