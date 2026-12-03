# RubyProtect

RubyProtect is a passive Bukkit/Spigot audit logger. It observes server events, stores a local history, and asynchronously sends Discord embeds. It never cancels events or changes players, inventories, permissions, or the world. Its only commands are `/rubyp reload` and `/rubyp test`; both require operator permission by default.

## Install

1. Download `RubyProtect-1.0.0.jar` from the workflow artifact or build it with `mvn clean test package`.
2. Put the jar in the server's `plugins` directory and start the server once.
3. Add the Discord webhook URLs in `plugins/RubyProtect/config.yml`, then run `/rubyp reload` or restart.

The only required configuration is webhook URLs. Empty URLs disable delivery for their route; observations continue to be recorded locally.

```yaml
webhooks:
  alerts: "https://discord.com/api/webhooks/..."
  identity: "https://discord.com/api/webhooks/..."
  inventory: "https://discord.com/api/webhooks/..."
  general: "https://discord.com/api/webhooks/..."
  eagler: ""
server-name: "Minecraft server"
storage: "sqlite"
```

High-severity events are delivered to `alerts` and their normal category route. Eagler-tagged events go to `eagler` when configured; high-severity Eagler events also go to `alerts`. Discord embeds use the event category as the title, event details as the description, compact player/severity/client fields, and a timestamp/server footer. JSON evidence alone is pretty-printed in a fenced `json` code block; other text is not fenced. Large evidence is replaced with an explicit truncated preview. All deliveries are grouped into Discord requests of up to 10 embeds. A bounded worker queue keeps network and database I/O off the server thread. Queue overflow is reported and drops the newest event. Webhook timeouts, rate limits, and transient server errors are retried asynchronously.

Use `/rubyp reload` (also `/rubyb reload`) after editing the config file. `/rubyp test` (also `/rubyb test`) sends a separate test embed to every configured route (alerts, identity, inventory, general, and optional Eagler) and reports delivery success/failure in game. Check the server console for HTTP status and Discord response details if a route test fails. Webhook URLs must be HTTPS Discord webhook URLs. If no routes are configured, the command explains this rather than claiming delivery.

## Recorded signals

The built-in Bukkit listener records login attempts, joins/quits/kicks, UUID/name/IP, decoded client brand, and a best-effort protocol version (including optional ProtocolSupport/ViaVersion API lookup when installed). It identifies Eagler brands from the proper Minecraft plugin-message string encoding and includes client brand/protocol fields in event embeds after identification. Console commands are logged with a `CONSOLE/PANEL` source label; RCON/remote-console sender classes are labeled separately where exposed, with optional remote-command event hooks on compatible forks. Player commands, chat, world changes, death/respawn, teleport/portal events, container access, inventory snapshots (join, quit, death, world change, container close), inventory clicks, item drops/pickups, block edits, and observed player hit rates are also recorded. Sensitive commands, credential-like links, edits to sensitive blocks, impossible stack/enchantment values, repeated failed connections, command bursts, chat bursts, and repeated chat messages are marked with higher severity. Common authentication commands have their arguments redacted from command evidence. Records include timestamps, server name, player context, client brand/protocol, and JSON evidence.

Webhook batches are split to stay below Discord's aggregate embed-size limit; empty category routes fall back to `general`. Webhook failures are isolated from the server thread.

## Storage

SQLite is bundled and starts automatically at `plugins/RubyProtect/history.db`. It stores deduplicated events, UUID/name/IP history, shared-IP account links, inventory snapshots, and observed ban-command history. Optional MySQL uses the bundled JDBC driver; set `storage: "mysql"` and provide `RUBYPROTECT_MYSQL_URL`, `RUBYPROTECT_MYSQL_USER`, and `RUBYPROTECT_MYSQL_PASSWORD` in the server environment. Database work runs on the audit worker.

## Compatibility and scope

The plugin compiles against the Bukkit/Spigot 1.8.8 API and uses Java 8 bytecode, avoiding compile-time references to newer API classes. This gives it a legacy API surface intended for 1.8.8 through modern Bukkit-compatible servers. The CI matrix labels requested API compatibility targets, but compiles that same 1.8.8 API surface; it does not claim to compile against a 26.3 API artifact or prove compatibility with every server fork. CI smoke-tests loading on Paper 1.20.4.

Bukkit only exposes a subset of the requested signals. This plugin cannot reliably inspect raw packets, ASN/country/VPN data, protocol handshakes beyond the client brand, private messages from arbitrary plugins, NBT internals, economy/trade plugins, permission denials, server-list ping behavior, or every plugin's ban/rollback actions. It logs observable events and commands rather than claiming those unavailable detectors. Chat, commands, and IP addresses can contain personal data; configure Discord and server access accordingly and disclose logging to your community.
