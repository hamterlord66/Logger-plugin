package dev.rubyprotect;

import org.bukkit.plugin.java.JavaPlugin;

public final class RubyProtectPlugin extends JavaPlugin {
    private AsyncAuditQueue queue;
    private SecurityListener listener;

    @Override public void onEnable() {
        saveDefaultConfig();
        SQLiteStore store = new SQLiteStore(this);
        queue = new AsyncAuditQueue(this, getConfig().getString("server-name", "Minecraft server"), store);
        queue.start();
        listener = new SecurityListener(this, queue);
        getServer().getPluginManager().registerEvents(listener, this);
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

    @Override public void onDisable() {
        if (queue != null) queue.stop();
    }
}
