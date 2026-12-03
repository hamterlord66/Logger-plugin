package dev.rubyprotect;

import org.bukkit.plugin.java.JavaPlugin;
import org.bukkit.event.Event;
import org.bukkit.event.EventExecutor;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;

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
                        listener.brandReceived(player, channel, message);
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
        registerOptionalRemoteCommandEvents();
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

            private void registerOptionalRemoteCommandEvents() {
                String[] eventClasses = {
                        "io.papermc.paper.event.server.RemoteServerCommandEvent",
                        "com.destroystokyo.paper.event.server.RemoteServerCommandEvent",
                        "org.bukkit.event.server.RemoteServerCommandEvent"
                };
                for (String eventClassName : eventClasses) {
                    try {
                        Class<?> eventClass = Class.forName(eventClassName, false, getClass().getClassLoader());
                        if (!Event.class.isAssignableFrom(eventClass)) continue;
                        final Class<? extends Event> eventType = eventClass.asSubclass(Event.class);
                        getServer().getPluginManager().registerEvent(eventType, listener, EventPriority.MONITOR,
                                new EventExecutor() {
                                    @Override public void execute(Listener ignored, Event event) {
                                        observeRemoteCommand(event);
                                    }
                                }, this, true);
                        getLogger().info("Registered optional remote-console command logging: " + eventClassName);
                    } catch (ClassNotFoundException ignored) {
                        // This server does not expose that optional event API.
                    } catch (Exception e) {
                        getLogger().fine("Could not register optional remote command event "
                                + eventClassName + ": " + e.getMessage());
                    }
                }
            }

            private void observeRemoteCommand(Event event) {
                if (event instanceof org.bukkit.event.server.ServerCommandEvent) {
                    listener.onConsoleCommand((org.bukkit.event.server.ServerCommandEvent) event);
                    return;
                }
                try {
                    Object command = event.getClass().getMethod("getCommand").invoke(event);
                    Object sender = event.getClass().getMethod("getSender").invoke(event);
                    if (command != null) {
                        listener.remoteCommandObserved(String.valueOf(command),
                                sender == null ? event.getClass().getName() : sender.getClass().getName());
                    }
                } catch (Exception e) {
                    getLogger().fine("Could not read remote command event: " + e.getMessage());
                }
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
