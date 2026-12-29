# Backup and restore

Your `.dwaalspoor` address is a key, and it exists only on your computer. If it is gone, your address is gone, and your name with it. Nobody can recover it for you. So make a backup as soon as others know your address.

```sh
dwaalspoor-vpn backup
```

The command asks for a passphrase. Leave it empty and you get one that cannot be guessed. In the GUI this is under *Settings*, at the bottom.

| In the backup | Not in the backup |
|---|---|
| All keys: your address, your router, your exit | Logs, statistics and the audit log |
| Your name and your address book | Known nodes: it finds them again by itself |
| All settings and services | Tokens of agents: make new ones |

## Restoring or moving

```sh
dwaalspoor-vpn restore dwaalspoor-2026-12-28.backup
```

You first see what is in it, and nothing is replaced until you confirm. If the node is running, it restarts by itself. On a new computer you do not have to set anything up first: install the program and restore the backup.

Changed your mind? `dwaalspoor-vpn restore --undo` puts back what was there. If the node cannot start with the backup, it does so by itself.

## Automatically

```sh
dwaalspoor-vpn backup --force /mnt/usb/node.backup < /root/passphrase.txt
```

The passphrase comes from standard input and not from the command line, because other programs can read the latter. Make the file with the passphrase readable only by yourself (`chmod 600`).

## Pitfalls

- **Never run two computers at the same time with the same backup.** They have the same address, and visitors end up at one of the two at random. When you move, switch the old one off first.
- **Do not keep the passphrase next to the backup.** Together they are you.
- **Passphrase lost is backup lost.** There is no back door.
- **All settings come along**, including those that belong to a computer. If you move from Linux to Windows, check `vpn.adapter`, `vpn.interface` and the addresses of your services.
- **A backup does not widen the rights of agents.** What you took away since then (`mcp.enabled`, `mcp.scopes`) stays away. On a new computer you get what is in the backup.
- **An old backup is usually good enough.** Your keys do not change. New services and names in your address book are of course not in it.

## How it is encrypted

Argon2id turns your passphrase into a key and uses 128 MiB of memory per attempt, so guessing is expensive. XChaCha20-Poly1305 encrypts the content and notices every changed byte. A passphrase has at least 12 characters.
