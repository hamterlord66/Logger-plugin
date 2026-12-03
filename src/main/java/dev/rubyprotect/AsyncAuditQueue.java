package dev.rubyprotect;

import org.bukkit.plugin.java.JavaPlugin;

import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Collections;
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
import java.util.concurrent.ConcurrentHashMap;

final class AsyncAuditQueue {
    private static final int CAPACITY = 4096;
    private static final int BATCH_SIZE = 10;
    private final JavaPlugin plugin;
    private volatile String serverName;
    private volatile Map<String, String> webhookRoutes;
    private final ArrayBlockingQueue<QueuedEvent> queue = new ArrayBlockingQueue<QueuedEvent>(CAPACITY);
    private final SQLiteStore store;
    private final AtomicBoolean overflowWarned = new AtomicBoolean();
    private final ConcurrentHashMap<String, Boolean> warnedRoutes = new ConcurrentHashMap<String, Boolean>();
    private volatile boolean running = true;
    private Thread worker;

    AsyncAuditQueue(JavaPlugin plugin, String serverName, SQLiteStore store) {
        this.plugin = plugin;
        this.serverName = serverName == null ? "Minecraft server"
                : serverName.substring(0, Math.min(128, serverName.length()));
        this.store = store;
        refreshConfig();
    }

    void start() {
        worker = new Thread(new Runnable() {
            @Override public void run() { consume(); }
        }, "RubyProtect-Webhook-Worker");
        worker.setDaemon(true);
        worker.start();
    }

    void offer(AuditEvent event) {
        if (!queue.offer(new QueuedEvent(event, null, null, null)) && overflowWarned.compareAndSet(false, true))
            plugin.getLogger().warning("Audit queue full; newest events are being dropped.");
    }

    void updateServerName(String name) {
        serverName = name == null || name.trim().isEmpty() ? "Minecraft server"
                : name.substring(0, Math.min(128, name.length()));
    }

    void refreshConfig() {
        Map<String, String> routes = new LinkedHashMap<String, String>();
        for (String route : new String[] {"alerts", "identity", "inventory", "general", "eagler"}) {
            String value = plugin.getConfig().getString("webhooks." + route, "");
            routes.put(route, value == null ? "" : value.trim());
        }
        webhookRoutes = Collections.unmodifiableMap(routes);
        updateServerName(plugin.getConfig().getString("server-name", "Minecraft server"));
    }

    void testRoutes(TestCallback callback) {
        String[] routes = {"general", "identity", "inventory", "alerts", "eagler"};
        String[] categories = {"general", "identity", "inventory", "alerts", "identity"};
        String[] severities = {"INFO", "INFO", "INFO", "HIGH", "MEDIUM"};
        for (int i = 0; i < routes.length; i++) {
            String route = routes[i];
            String webhook = webhookRoutes.get(route);
            if (webhook == null || webhook.trim().isEmpty()) continue;
            String detail = "Webhook delivery test (" + route + ")";
            String evidence = "{\"test\":true,\"route\":" + Json.quote(route) + ",\"id\":"
                    + Json.quote(java.util.UUID.randomUUID().toString()) + "}";
            AuditEvent event = AuditEvent.of(categories[i], severities[i], "RubyProtect", null,
                    "", "eagler".equals(route), detail, evidence);
            if (!queue.offer(new QueuedEvent(event, webhook, route, callback))
                    && overflowWarned.compareAndSet(false, true)) {
                plugin.getLogger().warning("Audit queue full; webhook tests could not all be queued.");
                callback.complete(route, false);
            }
        }
    }

    void stop() {
        running = false;
        if (worker != null) worker.interrupt();
    }

    private void consume() {
        try {
            while (running || !queue.isEmpty()) {
                try {
                    QueuedEvent first = queue.poll(500L, TimeUnit.MILLISECONDS);
                    if (first == null) continue;
                    List<QueuedEvent> batch = new ArrayList<QueuedEvent>(BATCH_SIZE);
                    batch.add(first);
                    queue.drainTo(batch, BATCH_SIZE - 1);
                    Map<String, List<AuditEvent>> deliveries = new LinkedHashMap<String, List<AuditEvent>>();
                    for (QueuedEvent queued : batch) {
                        AuditEvent event = queued.event;
                        if (!store.record(event)) continue;
                        if (queued.testRoute != null) {
                            send(queued.webhook, payload(serverName,
                                    java.util.Collections.singletonList(event)),
                                    queued.testRoute, queued.callback);
                            continue;
                        }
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
                if (payload(serverName, chunk).length() > 5500) {
                    chunk.remove(chunk.size() - 1);
                    break;
                }
                offset++;
            }
            if (chunk.isEmpty()) {
                chunk.add(events.get(offset++));
            }
            send(url, payload(serverName, chunk));
        }
    }

    private void send(String url, String body) {
        send(url, body, null, null);
    }

    private boolean send(String url, String body, String route, TestCallback callback) {
        int attempts = 0;
        String lastFailure = null;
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
                if (status >= 200 && status < 300) {
                    if (callback != null) callback.complete(route, true);
                    return true;
                }
                if (status == 429) {
                    lastFailure = "HTTP 429 rate limit";
                    long delay = retryDelay(connection);
                    if (!sleep(delay)) break;
                    continue;
                }
                if (status >= 500) {
                    lastFailure = "HTTP " + status;
                    if (!sleep(250L * attempts)) break;
                    continue;
                }
                String response = errorResponse(connection);
                warnWebhook(route, "Webhook" + (route == null ? "" : " route '" + route + "'")
                        + " returned HTTP " + status + (response.isEmpty() ? "." : ": " + response));
                if (callback != null) callback.complete(route, false);
                return false;
            } catch (Exception e) {
                lastFailure = e.getClass().getSimpleName();
                if (!sleep(250L * attempts)) break;
            } finally {
                if (connection != null) connection.disconnect();
            }
        }
        warnWebhook(route, "Webhook" + (route == null ? "" : " route '" + route + "'")
                + " failed after retries" + (lastFailure == null ? "." : " (" + lastFailure + ")."));
        if (callback != null) callback.complete(route, false);
        return false;
    }

    private String errorResponse(HttpURLConnection connection) {
        java.io.InputStream stream = connection.getErrorStream();
        if (stream == null) return "";
        try {
            byte[] data = new byte[512];
            int count = stream.read(data);
            stream.close();
            if (count <= 0) return "";
            String text = new String(data, 0, count, StandardCharsets.UTF_8)
                    .replace('\n', ' ').replace('\r', ' ').trim();
            return text.length() > 300 ? text.substring(0, 300) : text;
        } catch (Exception ignored) {
            return "";
        }
    }

    private void warnWebhook(String route, String message) {
        String key = route == null ? "normal" : route;
        if (warnedRoutes.putIfAbsent(key, Boolean.TRUE) == null)
            plugin.getLogger().warning(message);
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
        Map<String, String> routes = webhookRoutes;
        String eagler = routes.get("eagler");
        if (event.eagler && !eagler.trim().isEmpty()) targets.add(eagler);
        else {
            String categoryRoute = "identity".equals(event.category)
                    ? routes.get("identity")
                    : "inventory".equals(event.category)
                    ? routes.get("inventory")
                    : routes.get("general");
            if (categoryRoute.trim().isEmpty())
                categoryRoute = routes.get("general");
            if (!categoryRoute.trim().isEmpty()) targets.add(categoryRoute);
        }
        if ("HIGH".equals(event.severity)) {
            String alerts = routes.get("alerts");
            if (alerts != null && !alerts.trim().isEmpty()) targets.add(alerts);
        }
        return new ArrayList<String>(targets);
    }

    static String payload(String serverName, List<AuditEvent> events) {
        StringBuilder embeds = new StringBuilder();
        for (AuditEvent event : events) {
            if (embeds.length() > 0) embeds.append(',');
            StringBuilder fields = new StringBuilder();
            field(fields, "Severity", event.severity, true);
            field(fields, "Player", event.player, true);
            field(fields, "UUID", event.uuid, true);
            field(fields, "IP", event.ip, true);
            field(fields, "Eagler", event.eagler ? "EAGLER" : "No", true);
            field(fields, "Client brand", limit(event.clientBrand, 128), true);
            field(fields, "Protocol", limit(event.protocol, 64), true);
            String evidence = event.evidence == null ? "{}" : event.evidence;
            if (evidence.length() > 450) {
                evidence = "{\"truncated\":true,\"preview\":"
                        + Json.quote(evidence.substring(0, 380)) + "}";
            }
            field(fields, "Evidence", "```json\n" + prettyJson(evidence) + "\n```", false);
            SimpleDateFormat format = new SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.ROOT);
            format.setTimeZone(TimeZone.getTimeZone("UTC"));
            String timestamp = format.format(new Date(event.timestamp));
            embeds.append("{\"title\":").append(Json.quote("RubyProtect | " + event.category))
                    .append(",\"color\":").append(EventPolicy.color(event.severity))
                    .append(",\"description\":").append(Json.quote(limit(event.details, 3800)))
                    .append(",\"fields\":[").append(fields).append("],\"footer\":{\"text\":")
                    .append(Json.quote(serverName)).append("},\"timestamp\":")
                    .append(Json.quote(timestamp)).append('}');
        }
        return "{\"embeds\":[" + embeds + "]}";
    }

    static String prettyJson(String json) {
        StringBuilder formatted = new StringBuilder(json.length() + 32);
        char[] stack = new char[64];
        int depth = 0;
        boolean inString = false;
        boolean escaped = false;
        char previous = 0;
        for (int i = 0; i < json.length(); i++) {
            char current = json.charAt(i);
            if (inString) {
                formatted.append(current);
                if (escaped) escaped = false;
                else if (current == '\\') escaped = true;
                else if (current == '"') inString = false;
                previous = current;
                continue;
            }
            if (current == '"') {
                inString = true;
                formatted.append(current);
            } else if (current == '{' || current == '[') {
                if (depth == stack.length) return json;
                formatted.append(current);
                stack[depth++] = current;
                int next = nextNonWhitespace(json, i + 1);
                if (next < json.length() && !isMatchingClose(current, json.charAt(next))) {
                    formatted.append('\n');
                    appendIndent(formatted, depth);
                }
            } else if (current == '}' || current == ']') {
                if (depth == 0 || !isMatchingClose(stack[depth - 1], current)) return json;
                if (previous != stack[depth - 1] && previous != '[' && previous != '{') {
                    formatted.append('\n');
                    appendIndent(formatted, depth - 1);
                }
                depth--;
                formatted.append(current);
            } else if (current == ',') {
                formatted.append(",\n");
                appendIndent(formatted, depth);
            } else if (current == ':') {
                formatted.append(": ");
            } else if (!Character.isWhitespace(current)) {
                formatted.append(current);
            }
            previous = current;
        }
        return inString || depth != 0 ? json : formatted.toString();
    }

    private static int nextNonWhitespace(String value, int start) {
        while (start < value.length() && Character.isWhitespace(value.charAt(start))) start++;
        return start;
    }

    private static boolean isMatchingClose(char open, char close) {
        return (open == '{' && close == '}') || (open == '[' && close == ']');
    }

    private static void appendIndent(StringBuilder value, int depth) {
        for (int i = 0; i < depth; i++) value.append("  ");
    }

    private static void field(StringBuilder fields, String name, String value, boolean inline) {
        if (fields.length() > 0) fields.append(',');
        String safe = limit(value, 1000);
        fields.append("{\"name\":").append(Json.quote(name)).append(",\"value\":")
                .append(Json.quote(safe))
                .append(",\"inline\":").append(inline).append('}');
    }

    private static String limit(String value, int maximum) {
        String safe = value == null || value.isEmpty() ? "Unknown" : value;
        if (safe.length() > maximum) safe = safe.substring(0, maximum - 3) + "...";
        return safe;
    }

    interface TestCallback {
        void complete(String route, boolean success);
    }

    private static final class QueuedEvent {
        private final AuditEvent event;
        private final String webhook;
        private final String testRoute;
        private final TestCallback callback;

        private QueuedEvent(AuditEvent event, String webhook, String testRoute, TestCallback callback) {
            this.event = event;
            this.webhook = webhook;
            this.testRoute = testRoute;
            this.callback = callback;
        }
    }
}
