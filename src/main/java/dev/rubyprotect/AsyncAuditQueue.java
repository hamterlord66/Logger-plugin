package dev.rubyprotect;

import org.bukkit.plugin.java.JavaPlugin;

import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TimeZone;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

final class AsyncAuditQueue {
    private static final int CAPACITY = 4096;
    private static final int BATCH_SIZE = 10;
    private final JavaPlugin plugin;
    private final String serverName;
    private final ArrayBlockingQueue<AuditEvent> queue = new ArrayBlockingQueue<AuditEvent>(CAPACITY);
    private final SQLiteStore store;
    private final AtomicBoolean overflowWarned = new AtomicBoolean();
    private final AtomicBoolean webhookWarned = new AtomicBoolean();
    private volatile boolean running = true;
    private Thread worker;

    AsyncAuditQueue(JavaPlugin plugin, String serverName, SQLiteStore store) {
        this.plugin = plugin;
        this.serverName = serverName == null ? "Minecraft server"
                : serverName.substring(0, Math.min(128, serverName.length()));
        this.store = store;
    }

    void start() {
        worker = new Thread(new Runnable() {
            @Override public void run() { consume(); }
        }, "RubyProtect-Webhook-Worker");
        worker.setDaemon(true);
        worker.start();
    }

    void offer(AuditEvent event) {
        if (!queue.offer(event) && overflowWarned.compareAndSet(false, true))
            plugin.getLogger().warning("Audit queue full; newest events are being dropped.");
    }

    void stop() {
        running = false;
        if (worker != null) worker.interrupt();
    }

    private void consume() {
        try {
            while (running || !queue.isEmpty()) {
                try {
                    AuditEvent first = queue.poll(500L, TimeUnit.MILLISECONDS);
                    if (first == null) continue;
                    List<AuditEvent> batch = new ArrayList<AuditEvent>(BATCH_SIZE);
                    batch.add(first);
                    queue.drainTo(batch, BATCH_SIZE - 1);
                    Map<String, List<AuditEvent>> deliveries = new LinkedHashMap<String, List<AuditEvent>>();
                    for (AuditEvent event : batch) {
                        if (!store.record(event)) continue;
                        List<AuditEvent> eventsToDeliver = new ArrayList<AuditEvent>();
                        eventsToDeliver.add(event);
                        for (AuditEvent related : store.relatedEvents(event)) {
                            if (store.record(related)) eventsToDeliver.add(related);
                        }
                        for (AuditEvent item : eventsToDeliver) {
                            for (String target : webhooksFor(item)) {
                                if (target.trim().isEmpty()) continue;
                                List<AuditEvent> events = deliveries.get(target);
                                if (events == null) {
                                    events = new ArrayList<AuditEvent>();
                                    deliveries.put(target, events);
                                }
                                events.add(item);
                            }
                        }
                    }
                    for (Map.Entry<String, List<AuditEvent>> delivery : deliveries.entrySet())
                        deliver(delivery.getKey(), delivery.getValue());
                } catch (InterruptedException e) {
                    if (running) continue;
                } catch (Exception e) {
                    plugin.getLogger().warning("Audit worker error: " + e.getMessage());
                }
            }
        } finally {
            store.close();
        }
    }

    private void deliver(String url, List<AuditEvent> events) {
        int offset = 0;
        while (running && offset < events.size()) {
            List<AuditEvent> chunk = new ArrayList<AuditEvent>();
            while (offset < events.size() && chunk.size() < BATCH_SIZE) {
                chunk.add(events.get(offset));
                if (payload(chunk).length() > 5500) {
                    chunk.remove(chunk.size() - 1);
                    break;
                }
                offset++;
            }
            if (chunk.isEmpty()) {
                chunk.add(events.get(offset++));
            }
            send(url, payload(chunk));
        }
    }

    private void send(String url, String body) {
        int attempts = 0;
        while (running && attempts++ < 3) {
            HttpURLConnection connection = null;
            try {
                connection = (HttpURLConnection) new URL(url).openConnection();
                connection.setRequestMethod("POST");
                connection.setConnectTimeout(2000);
                connection.setReadTimeout(2000);
                connection.setDoOutput(true);
                connection.setRequestProperty("Content-Type", "application/json; charset=utf-8");
                byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
                connection.setFixedLengthStreamingMode(bytes.length);
                OutputStream output = connection.getOutputStream();
                output.write(bytes);
                output.close();
                int status = connection.getResponseCode();
                if (status >= 200 && status < 300) return;
                if (status == 429) {
                    long delay = retryDelay(connection);
                    if (!sleep(delay)) return;
                    continue;
                }
                if (status >= 500) {
                    if (!sleep(250L * attempts)) return;
                    continue;
                }
                warnWebhook("Discord webhook returned HTTP " + status + ".");
                return;
            } catch (Exception e) {
                if (!sleep(250L * attempts)) return;
            } finally {
                if (connection != null) connection.disconnect();
            }
        }
        warnWebhook("Discord webhook delivery failed after retries.");
    }

    private void warnWebhook(String message) {
        if (webhookWarned.compareAndSet(false, true)) plugin.getLogger().warning(message);
    }

    private long retryDelay(HttpURLConnection connection) {
        try {
            String header = connection.getHeaderField("Retry-After");
            if (header != null) return Math.max(250L, Math.min(5000L, (long) (Double.parseDouble(header) * 1000L)));
        } catch (NumberFormatException ignored) { }
        return 1000L;
    }

    private boolean sleep(long millis) {
        try { Thread.sleep(millis); return running; }
        catch (InterruptedException e) { Thread.currentThread().interrupt(); return false; }
    }

    private List<String> webhooksFor(AuditEvent event) {
        LinkedHashSet<String> targets = new LinkedHashSet<String>();
        String eagler = plugin.getConfig().getString("webhooks.eagler", "");
        if (event.eagler && !eagler.trim().isEmpty()) targets.add(eagler);
        else {
            String categoryRoute = "identity".equals(event.category)
                    ? plugin.getConfig().getString("webhooks.identity", "")
                    : "inventory".equals(event.category)
                    ? plugin.getConfig().getString("webhooks.inventory", "")
                    : plugin.getConfig().getString("webhooks.general", "");
            if (categoryRoute.trim().isEmpty())
                categoryRoute = plugin.getConfig().getString("webhooks.general", "");
            if (!categoryRoute.trim().isEmpty()) targets.add(categoryRoute);
        }
        if ("HIGH".equals(event.severity)) targets.add(plugin.getConfig().getString("webhooks.alerts", ""));
        targets.remove("");
        return new ArrayList<String>(targets);
    }

    private String payload(List<AuditEvent> events) {
        StringBuilder embeds = new StringBuilder();
        for (AuditEvent event : events) {
            if (embeds.length() > 0) embeds.append(',');
            StringBuilder fields = new StringBuilder();
            field(fields, "Category", event.category, true);
            field(fields, "Severity", event.severity, true);
            field(fields, "Player", event.player, true);
            field(fields, "UUID", event.uuid, true);
            field(fields, "IP", event.ip, true);
            field(fields, "Eagler", event.eagler ? "EAGLER" : "No", true);
            field(fields, "Details", event.details, false);
            String evidence = event.evidence == null ? "{}" : event.evidence;
            if (evidence.length() > 850) {
                evidence = "{\"truncated\":true,\"preview\":"
                        + Json.quote(evidence.substring(0, 780)) + "}";
            }
            field(fields, "Evidence (JSON)", evidence, false);
            SimpleDateFormat format = new SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.ROOT);
            format.setTimeZone(TimeZone.getTimeZone("UTC"));
            String timestamp = format.format(new Date(event.timestamp));
            embeds.append("{\"title\":\"RubyProtect | ").append(Json.quote(event.category))
                    .append("\",\"color\":").append(EventPolicy.color(event.severity))
                    .append(",\"fields\":[").append(fields).append("],\"footer\":{\"text\":")
                    .append(Json.quote(serverName)).append("},\"timestamp\":")
                    .append(Json.quote(timestamp)).append('}');
        }
        return "{\"embeds\":[" + embeds + "]}";
    }

    private void field(StringBuilder fields, String name, String value, boolean inline) {
        if (fields.length() > 0) fields.append(',');
        String safe = value == null || value.isEmpty() ? "Unknown" : value;
        if (safe.length() > 1000) safe = safe.substring(0, 997) + "...";
        fields.append("{\"name\":").append(Json.quote(name)).append(",\"value\":")
                .append(Json.quote(safe))
                .append(",\"inline\":").append(inline).append('}');
    }
}
