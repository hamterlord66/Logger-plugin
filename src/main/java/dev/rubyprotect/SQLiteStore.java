package dev.rubyprotect;

import org.bukkit.plugin.java.JavaPlugin;

import java.io.File;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

final class SQLiteStore {
    private final JavaPlugin plugin;
    private Connection connection;
    private boolean mysql;
    private boolean disabled;

    SQLiteStore(JavaPlugin plugin) {
        this.plugin = plugin;
    }

    synchronized boolean record(AuditEvent event) {
        if (disabled) return true;
        try {
            connect();
            String insert = mysql
                    ? "INSERT IGNORE INTO events(dedupe_key,category,severity,player,uuid,ip,eagler,details,evidence,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)"
                    : "INSERT OR IGNORE INTO events(dedupe_key,category,severity,player,uuid,ip,eagler,details,evidence,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)";
            PreparedStatement statement = connection.prepareStatement(insert);
            statement.setString(1, event.dedupeKey());
            statement.setString(2, event.category);
            statement.setString(3, event.severity);
            statement.setString(4, event.player);
            statement.setString(5, event.uuid);
            statement.setString(6, event.ip);
            statement.setInt(7, event.eagler ? 1 : 0);
            statement.setString(8, event.details);
            statement.setString(9, event.evidence);
            statement.setLong(10, event.timestamp);
            boolean fresh = statement.executeUpdate() > 0;
            statement.close();
            if (!fresh) return false;
            if (!event.uuid.isEmpty()) updateIdentity(event);
            if ("inventory".equals(event.category)) saveSnapshot(event);
            if (isBanCommand(event)) saveBan(event);
            return true;
        } catch (Exception e) {
            disabled = true;
            plugin.getLogger().warning("Could not write audit history: " + e.getMessage());
            return true;
        }
    }

    synchronized List<AuditEvent> relatedEvents(AuditEvent event) {
        List<AuditEvent> related = new ArrayList<AuditEvent>();
        if (disabled || !"Player joined".equals(event.details)) return related;
        try {
            connect();
            if (event.ip != null && !event.ip.isEmpty()) {
                PreparedStatement shared = connection.prepareStatement(
                        "SELECT uuid,name FROM identities WHERE ip=? AND uuid<>?");
                shared.setString(1, event.ip);
                shared.setString(2, event.uuid);
                ResultSet accounts = shared.executeQuery();
                StringBuilder matches = new StringBuilder();
                while (accounts.next()) {
                    if (matches.length() > 0) matches.append(',');
                    matches.append("{\"uuid\":").append(Json.quote(accounts.getString(1)))
                            .append(",\"name\":").append(Json.quote(accounts.getString(2))).append('}');
                }
                accounts.close();
                shared.close();
                if (matches.length() > 0) {
                    related.add(AuditEvent.of("identity", "MEDIUM", event.player,
                            java.util.UUID.fromString(event.uuid), event.ip, event.eagler,
                            "Shared IP with previously seen account(s)",
                            "{\"accounts\":[" + matches + "]}"));
                }
            }
            PreparedStatement bans = connection.prepareStatement(
                    "SELECT name,ip,details FROM ban_history WHERE uuid=? OR name=? OR ip=? LIMIT 1");
            bans.setString(1, event.uuid);
            bans.setString(2, event.player);
            bans.setString(3, event.ip);
            ResultSet previous = bans.executeQuery();
            if (previous.next()) {
                related.add(AuditEvent.of("identity", "HIGH", event.player,
                        java.util.UUID.fromString(event.uuid), event.ip, event.eagler,
                        "Join matches locally observed ban history",
                        "{\"matched_name\":" + Json.quote(previous.getString(1))
                                + ",\"matched_ip\":" + Json.quote(previous.getString(2))
                                + ",\"record\":" + Json.quote(previous.getString(3)) + "}"));
            }
            previous.close();
            bans.close();
            PreparedStatement oldIps = connection.prepareStatement(
                    "SELECT ip FROM identities WHERE uuid=? AND ip<>? LIMIT 1");
            oldIps.setString(1, event.uuid);
            oldIps.setString(2, event.ip);
            ResultSet ipRows = oldIps.executeQuery();
            if (ipRows.next()) {
                related.add(AuditEvent.of("identity", "MEDIUM", event.player,
                        java.util.UUID.fromString(event.uuid), event.ip, event.eagler,
                        "IP differs from previously observed address",
                        "{\"previous_ip\":" + Json.quote(ipRows.getString(1)) + "}"));
            }
            ipRows.close();
            oldIps.close();
            PreparedStatement oldNames = connection.prepareStatement(
                    "SELECT name FROM identity_names WHERE uuid=? AND name<>? LIMIT 5");
            oldNames.setString(1, event.uuid);
            oldNames.setString(2, event.player);
            ResultSet nameRows = oldNames.executeQuery();
            StringBuilder names = new StringBuilder();
            while (nameRows.next()) {
                if (names.length() > 0) names.append(',');
                names.append(Json.quote(nameRows.getString(1)));
            }
            nameRows.close();
            oldNames.close();
            if (names.length() > 0) {
                related.add(AuditEvent.of("identity", "MEDIUM", event.player,
                        java.util.UUID.fromString(event.uuid), event.ip, event.eagler,
                        "Username differs from previously observed name(s)",
                        "{\"previous_names\":[" + names + "]}"));
            }
        } catch (Exception e) {
            disabled = true;
            plugin.getLogger().warning("Could not query identity history: " + e.getMessage());
        }
        return related;
    }

    private void connect() throws Exception {
        if (connection != null && !connection.isClosed()) return;
        String storage = plugin.getConfig().getString("storage", "sqlite");
        mysql = "mysql".equalsIgnoreCase(storage);
        if (!mysql && !"sqlite".equalsIgnoreCase(storage))
            throw new IllegalArgumentException("Unsupported storage type: " + storage);
        if (mysql) {
            String url = System.getenv("RUBYPROTECT_MYSQL_URL");
            String user = System.getenv("RUBYPROTECT_MYSQL_USER");
            String password = System.getenv("RUBYPROTECT_MYSQL_PASSWORD");
            if (url == null || user == null) throw new IllegalStateException(
                    "MySQL selected but RUBYPROTECT_MYSQL_URL and RUBYPROTECT_MYSQL_USER are not set");
            connection = DriverManager.getConnection(url, user, password == null ? "" : password);
        } else {
            File file = new File(plugin.getDataFolder(), "history.db");
            if (!plugin.getDataFolder().exists() && !plugin.getDataFolder().mkdirs())
                throw new IllegalStateException("Could not create plugin data directory");
            connection = DriverManager.getConnection("jdbc:sqlite:" + file.getAbsolutePath());
        }
        createTables();
    }

    private void createTables() throws Exception {
        Statement statement = connection.createStatement();
        statement.executeUpdate("CREATE TABLE IF NOT EXISTS events (dedupe_key VARCHAR(255) PRIMARY KEY, category VARCHAR(64), severity VARCHAR(16), player VARCHAR(64), uuid VARCHAR(64), ip VARCHAR(128), eagler INTEGER, details TEXT, evidence TEXT, created_at BIGINT)");
        statement.executeUpdate("CREATE TABLE IF NOT EXISTS identities (uuid VARCHAR(64), name VARCHAR(64), ip VARCHAR(128), first_seen BIGINT, last_seen BIGINT, PRIMARY KEY(uuid,ip))");
        statement.executeUpdate("CREATE TABLE IF NOT EXISTS identity_names (uuid VARCHAR(64), name VARCHAR(64), first_seen BIGINT, last_seen BIGINT, PRIMARY KEY(uuid,name))");
        statement.executeUpdate(mysql
                ? "CREATE TABLE IF NOT EXISTS inventory_snapshots (id BIGINT AUTO_INCREMENT PRIMARY KEY, uuid VARCHAR(64), name VARCHAR(64), evidence TEXT, created_at BIGINT)"
                : "CREATE TABLE IF NOT EXISTS inventory_snapshots (id INTEGER PRIMARY KEY AUTOINCREMENT, uuid VARCHAR(64), name VARCHAR(64), evidence TEXT, created_at BIGINT)");
        statement.executeUpdate(mysql
                ? "CREATE TABLE IF NOT EXISTS ban_history (id BIGINT AUTO_INCREMENT PRIMARY KEY, uuid VARCHAR(64), name VARCHAR(64), ip VARCHAR(128), details TEXT, created_at BIGINT)"
                : "CREATE TABLE IF NOT EXISTS ban_history (id INTEGER PRIMARY KEY AUTOINCREMENT, uuid VARCHAR(64), name VARCHAR(64), ip VARCHAR(128), details TEXT, created_at BIGINT)");
        statement.executeUpdate("CREATE TABLE IF NOT EXISTS alt_links (uuid_a VARCHAR(64), uuid_b VARCHAR(64), ip VARCHAR(128), first_seen BIGINT, last_seen BIGINT, risk_score INTEGER, PRIMARY KEY(uuid_a,uuid_b,ip))");
        statement.close();
    }

    private void updateIdentity(AuditEvent event) throws Exception {
        String query = "SELECT first_seen FROM identities WHERE uuid=? AND ip=?";
        PreparedStatement select = connection.prepareStatement(query);
        select.setString(1, event.uuid);
        select.setString(2, event.ip);
        ResultSet rows = select.executeQuery();
        boolean exists = rows.next();
        long first = exists ? rows.getLong(1) : event.timestamp;
        rows.close();
        select.close();
        PreparedStatement update;
        if (exists) {
            update = connection.prepareStatement("UPDATE identities SET name=?,last_seen=? WHERE uuid=? AND ip=?");
            update.setString(1, event.player);
            update.setLong(2, event.timestamp);
            update.setString(3, event.uuid);
            update.setString(4, event.ip);
        } else {
            update = connection.prepareStatement("INSERT INTO identities(uuid,name,ip,first_seen,last_seen) VALUES(?,?,?,?,?)");
            update.setString(1, event.uuid);
            update.setString(2, event.player);
            update.setString(3, event.ip);
            update.setLong(4, first);
            update.setLong(5, event.timestamp);
        }
        update.executeUpdate();
        update.close();
        String nameLookup = "SELECT first_seen FROM identity_names WHERE uuid=? AND name=?";
        PreparedStatement nameQuery = connection.prepareStatement(nameLookup);
        nameQuery.setString(1, event.uuid);
        nameQuery.setString(2, event.player);
        ResultSet knownName = nameQuery.executeQuery();
        boolean nameExists = knownName.next();
        long nameFirstSeen = nameExists ? knownName.getLong(1) : event.timestamp;
        knownName.close();
        nameQuery.close();
        PreparedStatement nameUpdate;
        if (nameExists) {
            nameUpdate = connection.prepareStatement(
                    "UPDATE identity_names SET last_seen=? WHERE uuid=? AND name=?");
            nameUpdate.setLong(1, event.timestamp);
            nameUpdate.setString(2, event.uuid);
            nameUpdate.setString(3, event.player);
        } else {
            nameUpdate = connection.prepareStatement(
                    "INSERT INTO identity_names(uuid,name,first_seen,last_seen) VALUES(?,?,?,?)");
            nameUpdate.setString(1, event.uuid);
            nameUpdate.setString(2, event.player);
            nameUpdate.setLong(3, nameFirstSeen);
            nameUpdate.setLong(4, event.timestamp);
        }
        nameUpdate.executeUpdate();
        nameUpdate.close();
        if (event.ip != null && !event.ip.isEmpty()) {
            PreparedStatement linked = connection.prepareStatement(
                    "SELECT uuid,first_seen FROM identities WHERE ip=? AND uuid<>?");
            linked.setString(1, event.ip);
            linked.setString(2, event.uuid);
            ResultSet accounts = linked.executeQuery();
            while (accounts.next()) {
                String other = accounts.getString(1);
                long firstSeen = accounts.getLong(2);
                String a = event.uuid.compareTo(other) < 0 ? event.uuid : other;
                String b = event.uuid.compareTo(other) < 0 ? other : event.uuid;
                String upsert = mysql
                        ? "INSERT IGNORE INTO alt_links(uuid_a,uuid_b,ip,first_seen,last_seen,risk_score) VALUES(?,?,?,?,?,25)"
                        : "INSERT OR IGNORE INTO alt_links(uuid_a,uuid_b,ip,first_seen,last_seen,risk_score) VALUES(?,?,?,?,?,25)";
                PreparedStatement link = connection.prepareStatement(upsert);
                link.setString(1, a);
                link.setString(2, b);
                link.setString(3, event.ip);
                link.setLong(4, Math.min(firstSeen, event.timestamp));
                link.setLong(5, event.timestamp);
                link.executeUpdate();
                link.close();
            }
            accounts.close();
            linked.close();
        }
    }

    private void saveSnapshot(AuditEvent event) throws Exception {
        PreparedStatement statement = connection.prepareStatement(
                "INSERT INTO inventory_snapshots(uuid,name,evidence,created_at) VALUES(?,?,?,?)");
        statement.setString(1, event.uuid);
        statement.setString(2, event.player);
        statement.setString(3, event.evidence);
        statement.setLong(4, event.timestamp);
        statement.executeUpdate();
        statement.close();
    }

    private boolean isBanCommand(AuditEvent event) {
        if (!"identity".equals(event.category) || event.evidence == null) return false;
        String command = event.evidence.toLowerCase(Locale.ROOT);
        return command.contains("\"command\":\"/ban ") || command.contains("\"command\":\"/ban-ip ");
    }

    private void saveBan(AuditEvent event) throws Exception {
        String command = event.evidence;
        String lower = command.toLowerCase(Locale.ROOT);
        int start = lower.indexOf("/ban-ip ");
        int prefix = 8;
        if (start < 0) {
            start = lower.indexOf("/ban ");
            prefix = 5;
        }
        String target = event.player;
        String bannedIp = event.ip;
        if (start >= 0) {
            int targetStart = start + prefix;
            int targetEnd = command.indexOf('"', targetStart);
            int space = command.indexOf(' ', targetStart);
            if (space >= 0 && space < targetEnd) targetEnd = space;
            if (targetEnd < 0) targetEnd = space < 0 ? command.length() : space;
            if (targetEnd > targetStart) target = command.substring(targetStart, targetEnd);
            if (lower.startsWith("/ban-ip ", start)) bannedIp = target;
        }
        PreparedStatement statement = connection.prepareStatement(
                "INSERT INTO ban_history(uuid,name,ip,details,created_at) VALUES(?,?,?,?,?)");
        statement.setString(1, event.uuid);
        statement.setString(2, target);
        statement.setString(3, bannedIp);
        statement.setString(4, command);
        statement.setLong(5, event.timestamp);
        statement.executeUpdate();
        statement.close();
    }

    synchronized void close() {
        try { if (connection != null) connection.close(); }
        catch (Exception e) { plugin.getLogger().warning("Could not close audit database: " + e.getMessage()); }
    }
}
