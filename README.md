# mcp-jailbreak

Jailbreak iOS 14 – 26 (rootless / roothide). Requires ElleKit or substrate-compatible jailbreak + dpkg.

MCP server (HTTP, JSON-RPC 2.0, Streamable HTTP) running **on the jailbroken iPhone as root**
via a LaunchDaemon. Gives an AI agent SSH-equivalent access: shell, files, dpkg, app launch.

- Endpoint: `POST http://127.0.0.1:8090/mcp` · health: `GET /health` (binds **127.0.0.1 only** by default; set plist key `bind` to `0.0.0.0` for LAN)
- Port / auth optional via `/var/mobile/Library/Preferences/com.mcpjailbreak.plist`
  (`port` int, `token` string → then send `Authorization: Bearer <token>`)
- Filter: LaunchDaemon `com.mcpjailbreak.daemon` (no tweak injection needed)

## LAN variant

`com.mcpjailbreak.daemon.lan` (package name `..._lan` artifacts) is built with
`-DMJ_DEFAULT_BIND="0.0.0.0"`: after install the server is reachable **by device IP**
on port 8090 (`http://<iphone-ip>:8090/mcp`, `/health`). No auth — LAN only.
Plain package binds 127.0.0.1 (set plist `bind` to `0.0.0.0` to opt in).

## Tools

| tool | what |
|---|---|
| `run_command` | run shell command as root (`command`, optional `timeout` ≤300s), returns output + exit code |
| `read_file` | read file (utf8, or base64) |
| `write_file` | write file (utf8/base64), creates parents |
| `list_dir` | list directory |
| `install_deb` | `dpkg -i <path>` |
| `remove_package` | `dpkg -r <id>` |
| `launch_app` | `uiopen <bundle_id>` |
| `open_url` | `uiopen <url/scheme>` |
| `respring` | `killall -9 SpringBoard` |
| `device_info` | model, iOS, uptime, jb prefix |

## MCP client config

```json
{ "mcpServers": { "iphone": { "url": "http://<iphone-ip>:8090/mcp" } } }
```

Or over SSH tunnel: `ssh -N -L 8090:127.0.0.1:8090 root@<iphone-ip>` → `http://127.0.0.1:8090/mcp`.

## Build

```sh
make package FINALPACKAGE=1 THEOS_PACKAGE_SCHEME=rootless   # /var/jb
make package FINALPACKAGE=1 THEOS_PACKAGE_SCHEME=roothide   # roothide/theos
```

⚠️ No auth by default — LAN / SSH tunnel only.
