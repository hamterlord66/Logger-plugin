package dev.rubyprotect;

import org.bukkit.Material;
import org.bukkit.block.Block;
import org.bukkit.entity.Entity;
import org.bukkit.entity.Player;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import org.bukkit.event.block.BlockBreakEvent;
import org.bukkit.event.block.BlockPlaceEvent;
import org.bukkit.event.entity.EntityDamageByEntityEvent;
import org.bukkit.event.entity.PlayerDeathEvent;
import org.bukkit.event.inventory.InventoryClickEvent;
import org.bukkit.event.inventory.InventoryCloseEvent;
import org.bukkit.event.inventory.InventoryOpenEvent;
import org.bukkit.event.player.AsyncPlayerPreLoginEvent;
import org.bukkit.event.player.PlayerChangedWorldEvent;
import org.bukkit.event.player.PlayerCommandPreprocessEvent;
import org.bukkit.event.player.PlayerDropItemEvent;
import org.bukkit.event.player.PlayerInteractEvent;
import org.bukkit.event.player.PlayerJoinEvent;
import org.bukkit.event.player.PlayerKickEvent;
import org.bukkit.event.player.PlayerLoginEvent;
import org.bukkit.event.player.PlayerPickupItemEvent;
import org.bukkit.event.player.PlayerPortalEvent;
import org.bukkit.event.player.PlayerQuitEvent;
import org.bukkit.event.player.PlayerRespawnEvent;
import org.bukkit.event.player.PlayerTeleportEvent;
import org.bukkit.event.server.ServerCommandEvent;
import org.bukkit.inventory.ItemStack;
import org.bukkit.plugin.java.JavaPlugin;

import java.net.InetAddress;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

final class SecurityListener implements Listener {
    private final JavaPlugin plugin;
    private final AsyncAuditQueue queue;
    private final Set<UUID> eagler = new HashSet<UUID>();
    private final Set<UUID> active = new HashSet<UUID>();
    private final Map<UUID, Deque<Long>> hits = new HashMap<UUID, Deque<Long>>();
    private final Map<UUID, Long> lastCombat = new HashMap<UUID, Long>();
    private final Map<UUID, Deque<Long>> commandBursts = new HashMap<UUID, Deque<Long>>();
    private final Map<UUID, Deque<Long>> chatBursts = new HashMap<UUID, Deque<Long>>();
    private final Map<UUID, String> recentChat = new HashMap<UUID, String>();
    private final Map<UUID, Integer> repeatedChat = new HashMap<UUID, Integer>();
    private final Map<UUID, Long> recentChatAt = new HashMap<UUID, Long>();
    private final Map<String, Deque<Long>> failedLogins = new LinkedHashMap<String, Deque<Long>>();
    private final Map<String, Long> loginAlertAt = new HashMap<String, Long>();
    private final Map<UUID, ClientDetails> clientDetails = new HashMap<UUID, ClientDetails>();

    SecurityListener(JavaPlugin plugin, AsyncAuditQueue queue) {
        this.plugin = plugin;
        this.queue = queue;
    }

    void brandReceived(Player player, String channel, byte[] payload) {
        String brand = ClientFingerprint.decodeBrand(payload);
        ClientDetails details = new ClientDetails(brand, protocolVersion(player));
        clientDetails.put(player.getUniqueId(), details);
        boolean detected = EventPolicy.looksLikeEagler(brand, channel);
        if (detected) eagler.add(player.getUniqueId());
        emit("identity", detected ? "HIGH" : "INFO", player, "Client identified",
                "{\"channel\":" + Json.quote(channel) + ",\"brand\":" + Json.quote(brand)
                        + ",\"protocol\":" + Json.quote(details.protocol)
                        + ",\"eagler\":" + detected + "}");
    }

    @EventHandler(priority = EventPriority.MONITOR)
    public void onPreLogin(AsyncPlayerPreLoginEvent event) {
        InetAddress address = event.getAddress();
        String ip = address == null ? "" : address.getHostAddress();
        if (event.getLoginResult() != AsyncPlayerPreLoginEvent.Result.ALLOWED)
            trackFailedLogin(ip, event.getLoginResult().name());
        emit("identity", "INFO", event.getName(), event.getUniqueId(), ip, false,
                "Connection attempt (" + event.getLoginResult().name() + ")",
                "{\"result\":" + Json.quote(event.getLoginResult().name()) + "}");
    }

    @EventHandler(priority = EventPriority.MONITOR)
    public void onLogin(PlayerLoginEvent event) {
        if (event.getResult() != PlayerLoginEvent.Result.ALLOWED)
            emit("identity", "MEDIUM", event.getPlayer(), "Login attempt rejected: " + event.getResult().name(), "{}");
    }

    @EventHandler(priority = EventPriority.MONITOR)
    public void onJoin(PlayerJoinEvent event) {
        Player player = event.getPlayer();
        if (!active.add(player.getUniqueId()))
            emit("identity", "HIGH", player, "Duplicate active session UUID observed", "{}");
        ClientDetails details = clientDetails.get(player.getUniqueId());
        emit("identity", "INFO", player, "Player joined",
                "{\"brand\":" + Json.quote(details == null ? "pending" : details.brand)
                        + ",\"protocol\":" + Json.quote(details == null
                        ? protocolVersion(player) : details.protocol) + "}");
        snapshot(player, "join");
    }

    @EventHandler(priority = EventPriority.MONITOR)
    public void onQuit(PlayerQuitEvent event) {
        Player player = event.getPlayer();
        Long combatAt = lastCombat.remove(player.getUniqueId());
        if (combatAt != null && System.currentTimeMillis() - combatAt < 30000L)
            emit("alerts", "MEDIUM", player, "Player left shortly after combat",
                    "{\"seconds_since_hit\":" + ((System.currentTimeMillis() - combatAt) / 1000L) + "}");
        snapshot(player, "quit");
        emit("identity", "INFO", player, "Player quit", "{}");
        active.remove(player.getUniqueId());
        eagler.remove(player.getUniqueId());
        clientDetails.remove(player.getUniqueId());
        hits.remove(player.getUniqueId());
        commandBursts.remove(player.getUniqueId());
        chatBursts.remove(player.getUniqueId());
        recentChat.remove(player.getUniqueId());
        repeatedChat.remove(player.getUniqueId());
        recentChatAt.remove(player.getUniqueId());
    }

    @EventHandler(priority = EventPriority.MONITOR)
    public void onKick(PlayerKickEvent event) {
        emit("identity", "MEDIUM", event.getPlayer(), "Player kick: " + event.getReason(),
                "{\"leave_message\":" + Json.quote(String.valueOf(event.getLeaveMessage())) + "}");
    }

    @EventHandler(priority = EventPriority.MONITOR)
    public void onCommand(PlayerCommandPreprocessEvent event) {
        String command = event.getMessage();
        trackPlayerBurst(commandBursts, event.getPlayer(), "Unusually high command rate", 10000L, 20);
        String severity = EventPolicy.commandSeverity(command);
        String category = isIdentityCommand(command) ? "identity"
                : command.toLowerCase(Locale.ROOT).startsWith("/give") ? "inventory" : "general";
        emit(category, severity, event.getPlayer(), "Command executed", "{\"command\":"
                + Json.quote(EventPolicy.redactCommand(command)) + "}");
    }

    @EventHandler(priority = EventPriority.MONITOR)
    public void onConsoleCommand(ServerCommandEvent event) {
        String command = "/" + event.getCommand();
        String severity = EventPolicy.commandSeverity(command);
        String category = isIdentityCommand(command) ? "identity"
                : command.toLowerCase(Locale.ROOT).startsWith("/give") ? "inventory" : "general";
        org.bukkit.command.CommandSender sender = event.getSender();
        String senderClass = sender.getClass().getName();
        boolean remote = senderClass.toLowerCase(Locale.ROOT).contains("remote")
                || senderClass.toLowerCase(Locale.ROOT).contains("rcon");
        emit(category, severity, "CONSOLE", null, "", false,
                remote ? "Remote console/panel command executed" : "Server console/panel command executed",
                "{\"command\":" + Json.quote(EventPolicy.redactCommand(command))
                        + ",\"source\":" + Json.quote(remote ? "RCON/REMOTE" : "CONSOLE/PANEL")
                        + ",\"sender_class\":" + Json.quote(senderClass) + "}");
    }

    void remoteCommandObserved(String command, String senderClass) {
        String normalized = command.startsWith("/") ? command : "/" + command;
        String lower = normalized.toLowerCase(Locale.ROOT);
        String category = isIdentityCommand(normalized) ? "identity"
                : lower.startsWith("/give") ? "inventory" : "general";
        String source = senderClass.toLowerCase(Locale.ROOT).contains("rcon")
                || senderClass.toLowerCase(Locale.ROOT).contains("remote") ? "RCON/REMOTE" : "CONSOLE/PANEL";
        emit(category, EventPolicy.commandSeverity(normalized), "CONSOLE", null, "", false,
                "Remote console/panel command executed",
                "{\"command\":" + Json.quote(EventPolicy.redactCommand(normalized))
                        + ",\"source\":" + Json.quote(source)
                        + ",\"sender_class\":" + Json.quote(senderClass) + "}");
    }

    @EventHandler(priority = EventPriority.MONITOR)
    public void onChat(org.bukkit.event.player.AsyncPlayerChatEvent event) {
        final Player player = event.getPlayer();
        final String message = event.getMessage();
        final String severity = EventPolicy.chatSeverity(message);
        plugin.getServer().getScheduler().runTask(plugin, new Runnable() {
            @Override public void run() {
                trackPlayerBurst(chatBursts, player, "Unusually high chat rate", 10000L, 12);
                long now = System.currentTimeMillis();
                Long previousAt = recentChatAt.get(player.getUniqueId());
                Integer repeatCount = message.equals(recentChat.get(player.getUniqueId()))
                        && previousAt != null && now - previousAt < 30000L
                        ? repeatedChat.containsKey(player.getUniqueId())
                        ? repeatedChat.get(player.getUniqueId()) + 1 : 2 : 1;
                recentChat.put(player.getUniqueId(), message);
                repeatedChat.put(player.getUniqueId(), repeatCount);
                recentChatAt.put(player.getUniqueId(), now);
                if (repeatCount >= 5)
                    emit("alerts", "MEDIUM", player, "Repeated identical chat message",
                            "{\"repetitions\":" + repeatCount + ",\"message\":" + Json.quote(message) + "}");
                emit("general", severity, player, "Chat message",
                        "{\"message\":" + Json.quote(message) + "}");
            }
        });
    }

    @EventHandler(priority = EventPriority.MONITOR)
    public void onWorldChange(PlayerChangedWorldEvent event) {
        snapshot(event.getPlayer(), "world_change");
        emit("identity", "INFO", event.getPlayer(), "World changed",
                "{\"from\":" + Json.quote(event.getFrom().getName()) + ",\"to\":"
                        + Json.quote(event.getPlayer().getWorld().getName()) + "}");
    }

    @EventHandler(priority = EventPriority.MONITOR)
    public void onDeath(PlayerDeathEvent event) {
        snapshot(event.getEntity(), "death");
        emit("identity", "INFO", event.getEntity(), "Player died",
                "{\"drops\":" + event.getDrops().size() + ",\"message\":"
                        + Json.quote(String.valueOf(event.getDeathMessage())) + "}");
    }

    @EventHandler(priority = EventPriority.MONITOR)
    public void onRespawn(PlayerRespawnEvent event) {
        emit("identity", "INFO", event.getPlayer(), "Player respawned",
                "{\"world\":" + Json.quote(event.getRespawnLocation().getWorld().getName()) + "}");
    }

    @EventHandler(priority = EventPriority.MONITOR)
    public void onTeleport(PlayerTeleportEvent event) {
        emit("general", "INFO", event.getPlayer(), "Player teleport",
                "{\"cause\":" + Json.quote(event.getCause().name()) + ",\"from\":"
                        + Json.quote(location(event.getFrom().getWorld().getName(), event.getFrom().getX(),
                        event.getFrom().getY(), event.getFrom().getZ())) + ",\"to\":"
                        + Json.quote(location(event.getTo().getWorld().getName(), event.getTo().getX(),
                        event.getTo().getY(), event.getTo().getZ())) + "}");
    }

    @EventHandler(priority = EventPriority.MONITOR)
    public void onPortal(PlayerPortalEvent event) {
        emit("general", "INFO", event.getPlayer(), "Portal event",
                "{\"cause\":" + Json.quote(event.getCause().name()) + "}");
    }

    @EventHandler(priority = EventPriority.MONITOR)
    public void onInventoryOpen(InventoryOpenEvent event) {
        if (event.getPlayer() instanceof Player)
            emit("inventory", "INFO", (Player) event.getPlayer(), "Container opened",
                    "{\"type\":" + Json.quote(event.getInventory().getType().name()) + "}");
    }

    @EventHandler(priority = EventPriority.MONITOR)
    public void onInventoryClose(InventoryCloseEvent event) {
        if (event.getPlayer() instanceof Player) {
            Player player = (Player) event.getPlayer();
            snapshot(player, "container_close");
            emit("inventory", "INFO", player, "Container closed",
                    "{\"type\":" + Json.quote(event.getInventory().getType().name()) + "}");
        }
    }

    @EventHandler(priority = EventPriority.MONITOR)
    public void onInventoryClick(InventoryClickEvent event) {
        if (event.getWhoClicked() instanceof Player) {
            Player player = (Player) event.getWhoClicked();
            ItemStack item = event.getCurrentItem();
            boolean abnormal = isAbnormal(item);
            emit("inventory", abnormal ? "HIGH" : "INFO", player, "Inventory click",
                    "{\"action\":" + Json.quote(event.getAction().name()) + ",\"slot\":"
                            + event.getSlot() + ",\"item\":" + itemJson(item) + "}");
            if (abnormal) snapshot(player, "suspected_item_anomaly");
        }
    }

    @EventHandler(priority = EventPriority.MONITOR)
    public void onPlace(BlockPlaceEvent event) {
        Block block = event.getBlockPlaced();
        String material = block.getType().name();
        boolean sensitive = isSensitiveBlock(material, block.getLocation().getY());
        emit("general", sensitive ? "MEDIUM" : "INFO", event.getPlayer(), "Block placed",
                "{\"block\":" + Json.quote(material) + ",\"location\":"
                        + Json.quote(location(block.getWorld().getName(), block.getX(), block.getY(), block.getZ()))
                        + ",\"near_sensitive\":" + sensitive + "}");
    }

    @EventHandler(priority = EventPriority.MONITOR)
    public void onBreak(BlockBreakEvent event) {
        Block block = event.getBlock();
        String material = block.getType().name();
        boolean sensitive = isSensitiveBlock(material, block.getLocation().getY());
        emit("general", sensitive ? "MEDIUM" : "INFO", event.getPlayer(), "Block broken",
                "{\"block\":" + Json.quote(material) + ",\"location\":"
                        + Json.quote(location(block.getWorld().getName(), block.getX(), block.getY(), block.getZ()))
                        + ",\"near_sensitive\":" + sensitive + "}");
    }

    @EventHandler(priority = EventPriority.MONITOR)
    public void onInteract(PlayerInteractEvent event) {
        Block block = event.getClickedBlock();
        if (block == null) return;
        String material = block.getType().name();
        if (material.contains("CHEST") || material.contains("HOPPER") || material.contains("FURNACE")
                || material.contains("DISPENSER") || material.contains("DROPPER") || material.contains("SHULKER"))
            emit("inventory", "INFO", event.getPlayer(), "Container interaction",
                    "{\"block\":" + Json.quote(material) + ",\"action\":"
                            + Json.quote(event.getAction().name()) + "}");
    }

    @EventHandler(priority = EventPriority.MONITOR)
    public void onDrop(PlayerDropItemEvent event) {
        ItemStack item = event.getItemDrop().getItemStack();
        emit("inventory", isAbnormal(item) ? "HIGH" : "INFO", event.getPlayer(), "Item dropped",
                "{\"item\":" + itemJson(item) + "}");
    }

    @EventHandler(priority = EventPriority.MONITOR)
    public void onPickup(PlayerPickupItemEvent event) {
        ItemStack item = event.getItem().getItemStack();
        emit("inventory", isAbnormal(item) ? "HIGH" : "INFO", event.getPlayer(), "Item picked up",
                "{\"item\":" + itemJson(item) + "}");
    }

    @EventHandler(priority = EventPriority.MONITOR)
    public void onDamage(EntityDamageByEntityEvent event) {
        if (!(event.getDamager() instanceof Player)) return;
        Player attacker = (Player) event.getDamager();
        Deque<Long> samples = hits.get(attacker.getUniqueId());
        if (samples == null) {
            samples = new ArrayDeque<Long>();
            hits.put(attacker.getUniqueId(), samples);
        }
        long now = System.currentTimeMillis();
        samples.addLast(now);
        lastCombat.put(attacker.getUniqueId(), now);
        while (!samples.isEmpty() && now - samples.peekFirst() > 1000L) samples.removeFirst();
        if (samples.size() > 15) {
            Entity target = event.getEntity();
            emit("alerts", "HIGH", attacker, "Unusually high observed hit rate",
                    "{\"hits_in_last_second\":" + samples.size() + ",\"target\":"
                            + Json.quote(target.getType().name()) + "}");
        }
    }

    private void snapshot(Player player, String reason) {
        StringBuilder items = new StringBuilder("[");
        ItemStack[] contents = player.getInventory().getContents();
        for (int i = 0; i < contents.length; i++) {
            if (i > 0) items.append(',');
            items.append("{\"slot\":").append(i).append(",\"item\":").append(itemJson(contents[i])).append('}');
        }
        items.append(']');
        emit("inventory", "INFO", player, "Inventory snapshot: " + reason, items.toString());
    }

    private boolean isAbnormal(ItemStack item) {
        if (item == null || item.getType() == Material.AIR) return false;
        if (item.getAmount() > item.getType().getMaxStackSize()) return true;
        if (item.hasItemMeta()) {
            for (Map.Entry<org.bukkit.enchantments.Enchantment, Integer> enchant
                    : item.getItemMeta().getEnchants().entrySet()) {
                if (enchant.getValue() > enchant.getKey().getMaxLevel()) return true;
            }
        }
        return false;
    }

    private String itemJson(ItemStack item) {
        if (item == null) return "null";
        StringBuilder result = new StringBuilder("{\"type\":").append(Json.quote(item.getType().name()))
                .append(",\"amount\":").append(item.getAmount()).append(",\"durability\":")
                .append(item.getDurability()).append(",\"enchantments\":{");
        boolean first = true;
        if (item.hasItemMeta()) {
            for (Map.Entry<org.bukkit.enchantments.Enchantment, Integer> enchant
                    : item.getItemMeta().getEnchants().entrySet()) {
                if (!first) result.append(',');
                first = false;
                result.append(Json.quote(enchant.getKey().getName())).append(':').append(enchant.getValue());
            }
        }
        return result.append("}}").toString();
    }

    private boolean isSensitiveBlock(String material, double y) {
        String name = material.toUpperCase(Locale.ROOT);
        return name.contains("BEDROCK") || name.contains("BARRIER") || name.contains("COMMAND")
                || name.contains("SPAWNER") || name.contains("END_PORTAL") || y <= 5.0;
    }

    private boolean isIdentityCommand(String command) {
        String lower = command.toLowerCase(Locale.ROOT);
        return lower.startsWith("/op ") || lower.equals("/op") || lower.startsWith("/deop")
                || lower.startsWith("/ban") || lower.startsWith("/pardon")
                || lower.startsWith("/whitelist") || lower.startsWith("/permission")
                || lower.startsWith("/lp") || lower.startsWith("/pex");
    }

    private String location(String world, double x, double y, double z) {
        return world + " " + x + " " + y + " " + z;
    }

    private void emit(String category, String severity, Player player, String details, String evidence) {
        ClientDetails client = clientDetails.get(player.getUniqueId());
        queue.offer(AuditEvent.of(category, severity, player.getName(), player.getUniqueId(),
                ip(player), eagler.contains(player.getUniqueId()), details, evidence,
                client == null ? "" : client.brand,
                client == null ? protocolVersion(player) : client.protocol));
    }

    private void emit(String category, String severity, String player, UUID uuid, String ip,
                      boolean isEagler, String details, String evidence) {
        queue.offer(AuditEvent.of(category, severity, player, uuid, ip, isEagler, details, evidence));
    }

    private String ip(Player player) {
        return player.getAddress() == null || player.getAddress().getAddress() == null ? ""
                : player.getAddress().getAddress().getHostAddress();
    }

    private String protocolVersion(Player player) {
        return ClientFingerprint.protocolVersion(player, (JavaPlugin) plugin);
    }

    private static final class ClientDetails {
        private final String brand;
        private final String protocol;

        private ClientDetails(String brand, String protocol) {
            this.brand = brand;
            this.protocol = protocol;
        }
    }

    private void trackFailedLogin(String ip, String result) {
        if (ip == null || ip.isEmpty()) return;
        long now = System.currentTimeMillis();
        synchronized (failedLogins) {
            Deque<Long> attempts = failedLogins.get(ip);
            if (attempts == null) {
                if (failedLogins.size() >= 2048) {
                    String oldest = failedLogins.keySet().iterator().next();
                    failedLogins.remove(oldest);
                    loginAlertAt.remove(oldest);
                }
                attempts = new ArrayDeque<Long>();
                failedLogins.put(ip, attempts);
            }
            attempts.addLast(now);
            while (!attempts.isEmpty() && now - attempts.peekFirst() > 60000L)
                attempts.removeFirst();
            Long lastAlert = loginAlertAt.get(ip);
            if (attempts.size() >= 5 && (lastAlert == null || now - lastAlert > 60000L)) {
                loginAlertAt.put(ip, now);
                emit("alerts", "HIGH", "Unknown", null, ip, false,
                        "Repeated failed connection attempts",
                        "{\"attempts_last_minute\":" + attempts.size() + ",\"last_result\":"
                                + Json.quote(result) + "}");
            }
        }
    }

    private void trackPlayerBurst(Map<UUID, Deque<Long>> windows, Player player,
                                  String description, long windowMillis, int threshold) {
        long now = System.currentTimeMillis();
        Deque<Long> times = windows.get(player.getUniqueId());
        if (times == null) {
            times = new ArrayDeque<Long>();
            windows.put(player.getUniqueId(), times);
        }
        times.addLast(now);
        while (!times.isEmpty() && now - times.peekFirst() > windowMillis) times.removeFirst();
        if (times.size() == threshold)
            emit("alerts", "MEDIUM", player, description,
                    "{\"events_in_window\":" + times.size() + ",\"window_ms\":" + windowMillis + "}");
    }
}
