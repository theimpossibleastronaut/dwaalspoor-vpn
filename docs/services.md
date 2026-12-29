# Exposing services

By default nothing is reachable, not even for someone who knows your address. A closed port gives no answer, so others see no difference between "closed" and "does not exist".

```sh
dwaalspoor-vpn service add <name> <port> <local address>
dwaalspoor-vpn service list
dwaalspoor-vpn service remove <name>
```

Changes work at once and are kept.

The most important habit: **let your service listen only on `127.0.0.1`.** If it listens on `0.0.0.0`, it can also be found at your regular IP address, and someone can link the two.

## Caddy, only on dwaalspoor

`/etc/caddy/Caddyfile`:

```caddyfile
{
	auto_https off
	servers 127.0.0.1:8081 {
		listener_wrappers {
			proxy_protocol {
				allow 127.0.0.1/32
			}
		}
	}
}

http://marty.dwaalspoor:8081 {
	bind 127.0.0.1
	root * /srv/marty
	file_server
}
```

```sh
dwaalspoor-vpn service add web 80 127.0.0.1:8081 --proxy-protocol
```

Done: `http://marty.dwaalspoor/`.

- **Why no https?** The connection is already encrypted end to end and the address proves itself. A certificate for `.dwaalspoor` does not exist, so Caddy would request one in vain. Hence `auto_https off`.
- **`--proxy-protocol`** gives Caddy the real `.dwaalspoor` address of the visitor. Without it everything seems to come from `127.0.0.1`, and bans and limits do not work per visitor. Switch it on at both sides or at neither, otherwise you get only errors.

## Caddy, mixed with the regular internet

The same site, two doors:

```caddyfile
{
	servers 127.0.0.1:8081 {
		listener_wrappers {
			proxy_protocol {
				allow 127.0.0.1/32
			}
		}
	}
}

(site) {
	root * /srv/marty
	encode zstd gzip
	file_server
}

# regular internet, with automatic https
example.com {
	import site
}

# dwaalspoor
http://marty.dwaalspoor:8081 {
	bind 127.0.0.1
	import site
}
```

The `service add` command is the same as above.

**In this form your server is not anonymous.** Everyone can see that `example.com` and `marty.dwaalspoor` show the same thing. Your visitors do stay anonymous, and that is the gain here.

## IRC server, only on dwaalspoor

This example uses [Ergo](https://ergo.chat), an IRC server that is a single binary. In `ircd.yaml`:

```yaml
server:
    name: irc.marty.dwaalspoor
    listeners:
        "127.0.0.1:6668":
            proxy: true
    proxy-allowed-from:
        - localhost
    lookup-hostnames: false
```

```sh
dwaalspoor-vpn service add irc 6667 127.0.0.1:6668 --proxy-protocol
```

Connect with an ordinary client: server `marty.dwaalspoor`, port `6667`, TLS off. If your node runs without a network interface, set the SOCKS5 proxy `127.0.0.1:7650`.

Be careful with features that go around the server. DCC, such as file transfer, sends your own IP address to the other person. Switch that off in your client.

## IRC server, mixed

Add a second listener for the regular internet, with TLS:

```yaml
server:
    name: irc.example.com
    listeners:
        ":6697":
            tls:
                cert: /etc/letsencrypt/live/irc.example.com/fullchain.pem
                key: /etc/letsencrypt/live/irc.example.com/privkey.pem
        "127.0.0.1:6668":
            proxy: true
    proxy-allowed-from:
        - localhost
    ip-cloaking:
        enabled: true
```

People from both sides are now in the same channels. Keep `ip-cloaking` on, otherwise others see the IP address of visitors from the regular internet.

## Only for people you know

```sh
dwaalspoor-vpn service add ssh 22 127.0.0.1:22 --allow laptop.dwaalspoor
```

The address of the visitor is proven with a signature, so this is real access control. You do have to set one thing: by default, outgoing connections use a new address at every start. Set `vpn.identity` to `persistent` on the laptop and use the hash of that fixed address:

```sh
# on the laptop
dwaalspoor-vpn config set vpn.identity persistent
dwaalspoor-vpn status --json | grep client_address
```

Put that value after `--allow`. The name `laptop.dwaalspoor` belongs to the address at which the laptop is *reachable*, and that is deliberately a different address.

## UDP

```sh
dwaalspoor-vpn service add game 27015 127.0.0.1:27015 --proto udp
```

## The small print

- **Error pages and headers** can give your server away: a host name in an error message, a `Server` header, a link to your regular domain, a time zone.
- **Outgoing connections** of your web app, such as updates, webhooks and avatars, do not go through the network by themselves.
- **The same operator**: do not run your anonymous site on a server that also hosts your regular one. If they go down together, people know enough.
