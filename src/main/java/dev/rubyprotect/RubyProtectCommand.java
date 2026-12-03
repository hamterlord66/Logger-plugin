package dev.rubyprotect;

import org.bukkit.command.Command;
import org.bukkit.command.CommandExecutor;
import org.bukkit.command.CommandSender;
import org.bukkit.plugin.java.JavaPlugin;

final class RubyProtectCommand implements CommandExecutor {
    private final JavaPlugin plugin;
    private final RubyProtectPlugin rubyProtect;
    private final AsyncAuditQueue queue;

    RubyProtectCommand(RubyProtectPlugin plugin, AsyncAuditQueue queue) {
        this.plugin = plugin;
        this.rubyProtect = plugin;
        this.queue = queue;
    }

    @Override public boolean onCommand(final CommandSender sender, Command command, String label, String[] args) {
        if (!sender.hasPermission("rubyprotect.admin")) {
            sender.sendMessage("You do not have permission to use this command.");
            return true;
        }
        if (args.length != 1) {
            sender.sendMessage("Usage: /rubyp <reload|test>");
            return true;
        }
        if ("reload".equalsIgnoreCase(args[0])) {
            rubyProtect.reloadSettings();
            sender.sendMessage("RubyProtect configuration reloaded. Check console for webhook route status.");
            return true;
        }
        if ("test".equalsIgnoreCase(args[0])) {
            final int configured = configuredRoutes();
            if (configured == 0) {
                sender.sendMessage("RubyProtect has no webhook URLs configured. Set webhooks in config.yml, then run /rubyp reload.");
                return true;
            }
            sender.sendMessage("Sending a test embed to each of " + configured + " configured webhook route(s)...");
            queue.testRoutes(new AsyncAuditQueue.TestCallback() {
                @Override public void complete(final String route, final boolean success) {
                    if (!plugin.isEnabled()) return;
                    plugin.getServer().getScheduler().runTask(plugin, new Runnable() {
                        @Override public void run() {
                            sender.sendMessage("RubyProtect webhook test " + route + ": "
                                    + (success ? "delivered" : "FAILED; check server log and webhook URL"));
                        }
                    });
                }
            });
            return true;
        }
        sender.sendMessage("Usage: /rubyp <reload|test>");
        return true;
    }

    private int configuredRoutes() {
        int count = 0;
        for (String route : new String[] {"alerts", "identity", "inventory", "general", "eagler"}) {
            String webhook = plugin.getConfig().getString("webhooks." + route, "");
            if (webhook != null && !webhook.trim().isEmpty()) count++;
        }
        return count;
    }
}
