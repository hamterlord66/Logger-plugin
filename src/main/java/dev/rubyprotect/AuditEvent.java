package dev.rubyprotect;

import java.util.UUID;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

public final class AuditEvent {
    public final String category;
    public final String severity;
    public final String player;
    public final String uuid;
    public final String ip;
    public final boolean eagler;
    public final String details;
    public final String evidence;
    public final String clientBrand;
    public final String protocol;
    public final long timestamp;

    public AuditEvent(String category, String severity, String player, String uuid, String ip,
                      boolean eagler, String details, String evidence, long timestamp) {
        this(category, severity, player, uuid, ip, eagler, details, evidence, "", "unavailable", timestamp);
    }

    public AuditEvent(String category, String severity, String player, String uuid, String ip,
                      boolean eagler, String details, String evidence, String clientBrand,
                      String protocol, long timestamp) {
        this.category = category;
        this.severity = severity;
        this.player = player;
        this.uuid = uuid;
        this.ip = ip;
        this.eagler = eagler;
        this.details = details;
        this.evidence = evidence;
        this.clientBrand = clientBrand == null ? "" : clientBrand;
        this.protocol = protocol == null ? "unavailable" : protocol;
        this.timestamp = timestamp;
    }

    public static AuditEvent of(String category, String severity, String player, UUID uuid,
                                String ip, boolean eagler, String details, String evidence) {
        return new AuditEvent(category, severity, player, uuid == null ? "" : uuid.toString(),
                ip, eagler, details, evidence, System.currentTimeMillis());
    }

    public static AuditEvent of(String category, String severity, String player, UUID uuid,
                                String ip, boolean eagler, String details, String evidence,
                                String clientBrand, String protocol) {
        return new AuditEvent(category, severity, player, uuid == null ? "" : uuid.toString(),
                ip, eagler, details, evidence, clientBrand, protocol, System.currentTimeMillis());
    }

    public String dedupeKey() {
        String raw = category + "|" + uuid + "|" + player + "|" + ip + "|" + details + "|"
                + evidence + "|" + (timestamp / 5000L);
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(raw.getBytes("UTF-8"));
            StringBuilder result = new StringBuilder(64);
            for (byte value : digest) result.append(String.format("%02x", value & 0xff));
            return result.toString();
        } catch (NoSuchAlgorithmException e) {
            return Integer.toHexString(raw.hashCode());
        } catch (java.io.UnsupportedEncodingException e) {
            return Integer.toHexString(raw.hashCode());
        }
    }
}
