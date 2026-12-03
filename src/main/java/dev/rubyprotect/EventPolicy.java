package dev.rubyprotect;

import java.util.Locale;
import java.util.regex.Pattern;

final class EventPolicy {
    private static final Pattern URL = Pattern.compile("(?i)https?://\\S+");
    private static final Pattern SENSITIVE = Pattern.compile(
            "(?i)^/(op|deop|give|gamemode|ban(?:-ip)?|pardon(?:-ip)?|whitelist|permission|lp|pex|stop|reload)(\\s|$)");

    private EventPolicy() { }

    static String commandSeverity(String command) {
        return command != null && SENSITIVE.matcher(command.trim()).find() ? "HIGH" : "INFO";
    }

    static String chatSeverity(String message) {
        if (message == null) return "INFO";
        String lower = message.toLowerCase(Locale.ROOT);
        if (URL.matcher(message).find() && (lower.contains("login") || lower.contains("password")
                || lower.contains("verify") || lower.contains("eagler"))) return "HIGH";
        if (URL.matcher(message).find()) return "MEDIUM";
        return "INFO";
    }

    static boolean looksLikeEagler(String brand, String channel) {
        String value = ((brand == null ? "" : brand) + " " + (channel == null ? "" : channel))
                .toLowerCase(Locale.ROOT);
        return value.contains("eagler") || value.contains("eaglercraft") || value.contains("lax1dude");
    }

    static String redactCommand(String command) {
        if (command == null) return "";
        String trimmed = command.trim();
        int separator = trimmed.indexOf(' ');
        String name = (separator < 0 ? trimmed : trimmed.substring(0, separator)).toLowerCase(Locale.ROOT);
        if (name.equals("/login") || name.equals("/l") || name.equals("/register")
                || name.equals("/reg") || name.equals("/changepassword")
                || name.equals("/cp") || name.equals("/password"))
            return separator < 0 ? trimmed : trimmed.substring(0, separator) + " <redacted>";
        return command;
    }

    static int color(String severity) {
        if ("HIGH".equals(severity)) return 0xE74C3C;
        if ("MEDIUM".equals(severity)) return 0xF1C40F;
        return 0x3498DB;
    }
}
