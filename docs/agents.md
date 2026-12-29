# AI agents

The node has a built-in MCP server. Through it an agent can do almost everything you can: look around, test, change settings, manage services and restart. Everything it does is in the audit log.

## Connecting

Locally, over stdio:

```sh
claude mcp add dwaalspoor -- dwaalspoor-vpn mcp
```

Or in a configuration file:

```json
{ "mcpServers": { "dwaalspoor": { "command": "dwaalspoor-vpn", "args": ["mcp"] } } }
```

HTTP works too: `http://127.0.0.1:7657/mcp` with `Authorization: Bearer <token>`. The server speaks protocol 2026-07-28 and the older versions back to 2024-11-05.

## Scopes

| Scope | Default | Tools |
|---|---|---|
| `status` | on | `status`, `peers`, `integrity`, `traffic`, `exits`, `logs` |
| `diagnostics` | on | `resolve`, `ping`, `trace`, `port_check`, `leak_test` |
| `services` | on | `service_list`, `service_add`, `service_remove`, only for programs on this computer and for people named explicitly |
| `manage` | on | `settings`, `setting_change`, `vpn_mode`, `names`, `name_add`, `name_remove`, `port_info`, `audit_log`, `undo`, `restart`, `stop`, and services without the limits above |
| `fetch` | off | `fetch`: a page of a `.dwaalspoor` site |

The scopes are in the GUI under *Settings*, or use:

```sh
dwaalspoor-vpn config set mcp.scopes status,diagnostics,services,manage
dwaalspoor-vpn token create research --scope status,fetch
DWAALSPOOR_TOKEN=… dwaalspoor-vpn mcp
dwaalspoor-vpn token revoke research
```

A token can never do more than `mcp.scopes` allows. Tools without a scope are invisible to the agent.

`dwaalspoor-vpn mcp` uses a token of its own, with the name `default`. If you revoke it, it stays away, also after a restart. `dwaalspoor-vpn token create default` brings it back.

**Coming from version 0.2?** An update never gives an agent more rights unasked. Your old `mcp.scopes` stays. Switch `manage` on yourself with the first line above.

## The audit log

```sh
dwaalspoor-vpn audit              # everything
dwaalspoor-vpn audit --agents     # only agents
dwaalspoor-vpn audit undo 12      # put back what action 12 changed
```

In the GUI it is under *Logs*. Every line says who, what, the old and the new value, and how it ended. Your own changes and logins to the GUI are in it too, and so is what an agent tried but was not allowed to do.

- **The line is there before the action starts.** If it cannot be written, the action does not happen.
- **An agent cannot touch it.** It may read, but not erase, nor set how long the log is kept (`storage.audit_days`, one year by default).
- **The lines are chained.** Every line contains a hash of the previous one. If one disappears or changes, the node notices and reports it on the dashboard.
- **There is a limit:** 30 actions in a row, then one per five seconds. So nobody can bury one line under a thousand others. Every token has its own limit.

This does not prove everything. Whoever is administrator on your computer and has the key of the database can rewrite the whole log. Nothing on that same computer can prevent that.

## What an agent can never do

A model can be talked into things, for example by text on a web page. That is why these limits are in the server and not in the instructions:

- See, make or change keys, tokens, backups and secrets such as `network.psk`.
- Change its own rights: everything under `mcp`, `control` and `dev` is yours.
- Make you less anonymous with a setting. Locked are everything under `network`, the number of hops, `tunnels.allow_same_network`, `vpn.dns_upstream`, `vpn.kill_switch` and `node.redact_logs`.
- Let others use your connection or your home network: `exit.enabled`, `exit.allow`, `exit.hops`, `lan.share`, `lan.allow` and `gateway.trusted`.
- See with `status` which router is yours. Together with your address that would tell who you are.
- Expose the control port or the proxy as a service, not even through another name for your computer.
- Leave `.dwaalspoor` with `fetch`, not even after a redirect. The content comes back as `untrusted_content`.
- Leave your node unreachable with a wrong setting: if it does not start, it puts the old settings back.

## Pitfalls

- **Preferably do not combine `fetch` with `manage`.** A page can contain hidden instructions. An agent that falls for them and may also manage can open a service to everyone. You see it in the audit log, but only afterwards. Give reading pages to a second token without `manage`.
- **If the agent has a shell under your user,** it can read `admin.token` itself if you can. Run the node as a system service and keep the agent's user out of the `dwaalspoor` group. Give it a token of its own.
- **`port_info` contains your real IP addresses,** `port_check` and `leak_test` do not. If an agent should not see them, give it `diagnostics` without `manage`.
- **`vpn_mode` set to `split` removes your protection.** An agent with `manage` can do that. You see it on the dashboard and in the audit log.
- **`stop` is one-way.** After it the MCP server is gone too, and only you can start it again.
