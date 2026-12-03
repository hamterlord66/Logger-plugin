package dev.rubyprotect;

import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import java.util.Collections;

public class EventPolicyTest {
    @Test public void marksSensitiveCommandsWithoutBlockingThem() {
        assertEquals("HIGH", EventPolicy.commandSeverity("/op alex"));
        assertEquals("HIGH", EventPolicy.commandSeverity("/reload"));
        assertEquals("HIGH", EventPolicy.commandSeverity("/ban-ip 192.0.2.1"));
        assertEquals("INFO", EventPolicy.commandSeverity("/say hello"));
        assertEquals("INFO", EventPolicy.commandSeverity("/opinion alex"));
    }

    @Test public void flagsCredentialLinksAndRecognizesEaglerBrands() {
        assertEquals("HIGH", EventPolicy.chatSeverity("verify your login at https://example.invalid/login"));
        assertEquals("MEDIUM", EventPolicy.chatSeverity("visit https://example.invalid"));
        assertEquals("INFO", EventPolicy.chatSeverity("hello"));
        assertTrue(EventPolicy.looksLikeEagler("EaglercraftX 1.8", "MC|Brand"));
        assertFalse(EventPolicy.looksLikeEagler("vanilla", "minecraft:brand"));
    }

    @Test public void jsonEscapesControlCharacters() {
        assertEquals("\"a\\n\\\"b\\\\c\"", Json.quote("a\n\"b\\c"));
    }

    @Test public void redactsCommonAuthenticationCommandArguments() {
        assertEquals("/login <redacted>", EventPolicy.redactCommand("/login CorrectHorseBatteryStaple"));
        assertEquals("/say public message", EventPolicy.redactCommand("/say public message"));
    }

    @Test public void distinctCommandEvidenceDoesNotCollapseIntoOneDedupeKey() {
        AuditEvent give = AuditEvent.of("general", "INFO", "alex", null, "", false,
                "Command executed", "{\"command\":\"/give alex diamond\"}");
        AuditEvent ban = AuditEvent.of("general", "INFO", "alex", null, "", false,
                "Command executed", "{\"command\":\"/ban alex\"}");
        assertFalse(give.dedupeKey().equals(ban.dedupeKey()));
    }

    @Test public void discordEmbedTitleIsValidJsonAndKeepsCategory() {
        AuditEvent event = AuditEvent.of("general", "INFO", "alex", null, "", false,
                "test", "{\"sample\":true}");
        String payload = AsyncAuditQueue.payload("Test server", Collections.singletonList(event));
        assertTrue(payload.contains("\"title\":\"RubyProtect | general\",\"color\":"));
        assertFalse(payload.contains("\"title\":\"RubyProtect | general\"\",\"color\":"));
        assertTrue(payload.contains("\"description\":\"test\""));
        assertFalse(payload.contains("\"name\":\"Category\""));
        assertTrue(payload.contains("\"footer\":{\"text\":\"Test server\"}"));
    }

    @Test public void formatsOnlyJsonEvidenceAsAFencedPrettyCodeBlock() {
        AuditEvent event = AuditEvent.of("general", "INFO", "alex", null, "", false,
                "Command executed", "{\"command\":\"/say hello\",\"count\":2}");
        String payload = AsyncAuditQueue.payload("Test server", Collections.singletonList(event));
        assertTrue(payload.contains("\"name\":\"Evidence\",\"value\":\"```json\\n{\\n  \\\"command\\\": \\\"/say hello\\\",\\n  \\\"count\\\": 2\\n}\\n```\""));
        assertEquals(1, count(payload, "```"));
        assertEquals("{\n  \"text\": \"a, b\",\n  \"list\": [\n    1,\n    2\n  ]\n}",
                AsyncAuditQueue.prettyJson("{\"text\":\"a, b\",\"list\":[1,2]}"));
    }

    @Test public void leavesMalformedJsonEvidenceUnmodified() {
        assertEquals("{broken", AsyncAuditQueue.prettyJson("{broken"));
    }

    @Test public void keepsEvidenceCodeFenceIntactWhenJsonIsLarge() {
        StringBuilder preview = new StringBuilder("{\"data\":\"");
        for (int i = 0; i < 800; i++) preview.append('x');
        preview.append("\"}");
        AuditEvent event = AuditEvent.of("inventory", "INFO", "alex", null, "", false,
                "Inventory snapshot", preview.toString());
        String payload = AsyncAuditQueue.payload("Test server", Collections.singletonList(event));
        assertTrue(payload.contains("\"name\":\"Evidence\",\"value\":\"```json\\n"));
        assertTrue(payload.contains("\\n```\",\"inline\":false"));
        assertTrue(payload.contains("\\\"truncated\\\": true"));
        assertEquals(2, count(payload, "```"));
    }

    @Test public void decodesVanillaClientBrandPayloadAndEaglerBrand() {
        byte[] brand = "EaglercraftX 1.8".getBytes(java.nio.charset.StandardCharsets.UTF_8);
        byte[] payload = new byte[brand.length + 1];
        payload[0] = (byte) brand.length;
        System.arraycopy(brand, 0, payload, 1, brand.length);
        assertEquals("EaglercraftX 1.8", ClientFingerprint.decodeBrand(payload));
        assertTrue(EventPolicy.looksLikeEagler(ClientFingerprint.decodeBrand(payload), "MC|Brand"));
    }

    private int count(String text, String value) {
        int occurrences = 0;
        int index = 0;
        while ((index = text.indexOf(value, index)) >= 0) {
            occurrences++;
            index += value.length();
        }
        return occurrences;
    }
}
