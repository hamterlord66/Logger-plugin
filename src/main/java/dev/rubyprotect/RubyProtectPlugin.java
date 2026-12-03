package dev.rubyprotect;

import org.bukkit.plugin.java.JavaPlugin;

public final class RubyProtectPlugin extends JavaPlugin {
    private AsyncAuditQueue queue;
    private SecurityListener listener;

    @Override public void onEnable() {
        saveDefaultConfig();
        validateWebhooks();
        SQLiteStore store = new SQLiteStore(this);
        queue = new AsyncAuditQueue(this, getConfig().getString("server-name", "Minecraft server"), store);
        queue.start();
        listener = new SecurityListener(this, queue);
        getServer().getPluginManager().registerEvents(listener, this);
        if (getCommand("rubyp") == null) {
            getLogger().severe("Command 'rubyp' is missing from plugin.yml; plugin commands are unavailable.");
        } else {
            getCommand("rubyp").setExecutor(new RubyProtectCommand(this, queue));
        }
        org.bukkit.plugin.messaging.PluginMessageListener brandListener =
                new org.bukkit.plugin.messaging.PluginMessageListener() {
                    @Override public void onPluginMessageReceived(String channel,
                            org.bukkit.entity.Player player, byte[] message) {
                        String brand = new String(message, java.nio.charset.StandardCharsets.UTF_8);
                        listener.brandReceived(player, channel, brand);
                    }
                };
        try {
            getServer().getMessenger().registerIncomingPluginChannel(this, "MC|Brand", brandListener);
        } catch (Exception e) {
            getLogger().fine("Legacy client-brand channel unavailable: " + e.getMessage());
        }
        try {
            getServer().getMessenger().registerIncomingPluginChannel(this, "minecraft:brand", brandListener);
        } catch (Exception e) {
            getLogger().fine("Namespaced client-brand channel unavailable: " + e.getMessage());
        }
    }

    void reloadSettings() {
        reloadConfig();
        validateWebhooks();
        if (queue != null) queue.refreshConfig();
    }

    private void validateWebhooks() {
        int configuredRoutes = 0;
        for (String route : new String[] {"alerts", "identity", "inventory", "general", "eagler"}) {
            String webhook = getConfig().getString("webhooks." + route, "");
            if (webhook == null || webhook.trim().isEmpty()) continue;
            if (!webhook.startsWith("https://")) {
                getLogger().warning("Webhook route '" + route + "' must use HTTPS; that route is disabled.");
                getConfig().set("webhooks." + route, "");
                continue;
            }
            configuredRoutes++;
        }
        if (configuredRoutes == 0)
            getLogger().warning("No HTTPS webhook URLs configured. Events will be recorded locally only.");
        else
            getLogger().info("Passive audit logging enabled with " + configuredRoutes + " webhook route(s).");
    }

    @Override public void onDisable() {
        if (queue != null) queue.stop();
    }
}
