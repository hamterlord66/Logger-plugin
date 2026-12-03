package dev.rubyprotect;

import org.bukkit.entity.Player;
import org.bukkit.plugin.Plugin;
import org.bukkit.plugin.java.JavaPlugin;

import java.nio.charset.StandardCharsets;
import java.util.UUID;

final class ClientFingerprint {
    private ClientFingerprint() { }

    static String decodeBrand(byte[] payload) {
        if (payload == null || payload.length == 0) return "";
        try {
            int length = 0;
            int shift = 0;
            int index = 0;
            while (index < payload.length && shift < 35) {
                int current = payload[index++] & 0xff;
                length |= (current & 0x7f) << shift;
                if ((current & 0x80) == 0) {
                    if (length < 0 || length > payload.length - index) return raw(payload);
                    return new String(payload, index, length, StandardCharsets.UTF_8);
                }
                shift += 7;
            }
        } catch (RuntimeException ignored) {
            return raw(payload);
        }
        return raw(payload);
    }

    static String protocolVersion(Player player, JavaPlugin plugin) {
        String protocol = fromProtocolSupport(player, integrationLoader(plugin, "ProtocolSupport"));
        if (!protocol.isEmpty()) return protocol;
        protocol = fromViaVersion(player, integrationLoader(plugin, "ViaVersion"));
        if (!protocol.isEmpty()) return protocol;
        try {
            Object value = player.getClass().getMethod("getProtocolVersion").invoke(player);
            return String.valueOf(value);
        } catch (Exception ignored) {
            return "unavailable";
        }

        private static ClassLoader integrationLoader(JavaPlugin plugin, String name) {
            Plugin integration = plugin.getServer().getPluginManager().getPlugin(name);
            return integration == null ? plugin.getClass().getClassLoader() : integration.getClass().getClassLoader();
        }
    }

    private static String fromProtocolSupport(Object player, ClassLoader loader) {
        try {
            Class<?> api = Class.forName("protocolsupport.api.ProtocolSupportAPI", false, loader);
            Object version = api.getMethod("getProtocolVersion", findPlayerType(player)).invoke(null, player);
            Object name = version.getClass().getMethod("getName").invoke(version);
            return String.valueOf(name);
        } catch (Exception ignored) {
            return "";
        }
    }

    private static String fromViaVersion(Object player, ClassLoader loader) {
        try {
            Class<?> via = Class.forName("com.viaversion.viaversion.api.Via", false, loader);
            Object api = via.getMethod("getAPI").invoke(null);
            Object version = api.getClass().getMethod("getPlayerVersion", UUID.class)
                    .invoke(api, player.getClass().getMethod("getUniqueId").invoke(player));
            int protocolId = ((Number) version).intValue();
            Class<?> protocolVersion = Class.forName(
                    "com.viaversion.viaversion.api.protocol.version.ProtocolVersion", false, loader);
            Object resolved = protocolVersion.getMethod("getProtocol", int.class).invoke(null, protocolId);
            return String.valueOf(protocolVersion.getMethod("getName").invoke(resolved));
        } catch (Exception ignored) {
            return "";
        }
    }

    private static Class<?> findPlayerType(Object player) throws ClassNotFoundException {
        for (Class<?> type : player.getClass().getInterfaces()) {
            if ("org.bukkit.entity.Player".equals(type.getName())) return type;
        }
        return Class.forName("org.bukkit.entity.Player", false, player.getClass().getClassLoader());
    }

    private static String raw(byte[] payload) {
        return new String(payload, StandardCharsets.UTF_8);
    }
}
