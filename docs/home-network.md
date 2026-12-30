# Home network

Two things that are often confused:

- **The gateway** lets devices at home go out through the network. Your TV does not have Dwaalspoor, but comes along anyway.
- **Home from anywhere** works the other way around: with your laptop on the road you reach your NAS, printer and cameras at home.

## The gateway

Linux only. An old laptop or a Raspberry Pi is enough.

```sh
sudo dwaalspoor-vpn mode full
sudo dwaalspoor-vpn gateway on
sudo dwaalspoor-vpn restart
dwaalspoor-vpn gateway            # what to fill in on the device
```

The GUI has the same under *Settings*. On the TV or phone, choose *manual* or *static* in the network settings:

| Field | What to fill in |
|---|---|
| IP address | A free address in your network, such as `192.168.1.240` |
| Subnet mask | What `gateway` shows, almost always `255.255.255.0` |
| Gateway or router | The address of the computer with Dwaalspoor |
| DNS | `198.18.77.53` |

To check: open a site on the device that shows your IP address. It should show the address of an exit.

- **`.dwaalspoor` works on those devices too**, in an ordinary browser with `http://` in front.
- **If the node is in `split`,** only `.dwaalspoor` goes through the network. The rest of your TV goes directly, with your own IP address.
- **The kill switch applies to them too.** If the node crashes in `full`, those devices have no internet. If you stop it yourself on a computer that also forwards traffic for Docker or something else, they go directly again.
- **The outside world does not see that there is a TV behind it.** All connections start anew from your node.
- **Those devices are guests.** They do not get to services of this node that have an `--allow` list, or to the networks in `lan.reach`. Only your own devices there? `sudo dwaalspoor-vpn config set gateway.trusted true` gives them the same access as this computer. To services of others they always look like this node: whoever lets your node in, lets them in too.

**Pitfalls**

- **IPv6 goes around the gateway.** Your router gives every device IPv6 addresses, and that route does not pass Dwaalspoor. Switch IPv6 off on the device or on your router. `gateway` warns if this applies to you.
- **A firewall blocks forwarding.** With ufw: `sudo ufw route allow out on dwaal0`. Docker blocks it too, and forgets the rules at a restart:

  ```sh
  sudo iptables -I DOCKER-USER -o dwaal0 -j ACCEPT
  sudo iptables -I DOCKER-USER -i dwaal0 -j ACCEPT
  ```

- **Give the computer a fixed address,** through your router (DHCP reservation). If it gets another one tomorrow, your TV has no internet.
- **Everyone on your network may use the gateway.** Limit it with `gateway.networks`, for example to a separate network for your devices.
- **Streaming services often refuse exits,** because they recognise data centres. An [exit of your own](exit.md#your-own-node-as-an-exit) sometimes helps.

## Home from anywhere

On the node at home, a computer that is always on:

```sh
sudo dwaalspoor-vpn lan share 192.168.1.0/24 --allow laptop.dwaalspoor
sudo dwaalspoor-vpn restart
```

On your laptop:

```sh
sudo dwaalspoor-vpn lan reach home.dwaalspoor 192.168.1.0/24
sudo dwaalspoor-vpn restart
```

After that, `http://192.168.1.20` works on your laptop as if you were at home. Your router does not have to forward anything, and your home address is not listed anywhere.

`laptop.dwaalspoor` and `home.dwaalspoor` are the addresses that `dwaalspoor-vpn status` shows. If you have not registered a name, use the long hash.

**Only those on the list get in.** To everyone else it looks as if nothing is there: they get no answer, not even a refusal.

**Are you somewhere with the same address range?** Many networks use `192.168.1.0/24`. Then give home another range on your laptop:

```sh
sudo dwaalspoor-vpn lan reach home.dwaalspoor 192.168.1.0/24 --as 10.44.1.0/24
```

Your NAS at `192.168.1.20` is called `10.44.1.20` there.

**Pitfalls**

- **Ping does not work,** only TCP and UDP. Test with the site or program itself.
- **Names of devices at home do not work,** such as `nas.local` or `printer.lan`. Use the IP address. In `full` mode that is also true for an ordinary internet name that points to an address at home. Otherwise any website could let your browser talk to your devices.
- **Whoever may enter can reach the whole range.** If someone needs only one program, expose a [service](services.md) instead. That is safer.
- **If you lose the laptop,** take it off the list: `sudo dwaalspoor-vpn config set lan.allow ''` and restart the node at home. The laptop has its own key, so the rest of your network does not have to change.
- **On Windows, macOS and BSD** this feature is built but not tested on a real system. Only the side that calls home (`reach`) makes a route there.
