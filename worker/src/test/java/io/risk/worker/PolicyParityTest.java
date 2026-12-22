package io.risk.worker;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

/**
 * Verifies {@link WorkerPolicy} and {@link EventSanitizer} against the same shared fixture
 * tested by {@code backend}'s {@code PolicyParityTest} so both modules enforce identical
 * allowlists, secret redaction rules, and sanitizer patterns.
 */
class PolicyParityTest {
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private static Path fixturePath() {
        String override = System.getProperty("parity.fixture");
        if (override != null && !override.isBlank()) {
            return Path.of(override);
        }
        return Path.of("..", "tests", "fixtures", "policy-parity.json");
    }

    private static JsonNode loadFixture() throws IOException {
        Path path = fixturePath();
        // Skip only inside isolated Docker image build contexts that omit repo-root tests/.
        assumeTrue(Files.exists(path), "Parity fixture not present at " + path);
        return MAPPER.readTree(Files.readString(path));
    }

    @Test
    void policyMatchesSharedParityFixture() throws IOException {
        JsonNode cases = loadFixture().path("policyCases");
        assertTrue(cases.isArray() && !cases.isEmpty());

        for (JsonNode testCase : cases) {
            String name = testCase.path("name").asString();
            boolean expectedAllowed = testCase.path("allowed").asBoolean();
            String yaml = testCase.path("yaml").asString();

            var result = WorkerPolicy.validateAndSanitizeForNamespace(
                yaml, "sim-parity", WorkerPolicy.DEFAULT_ALLOWED_REGISTRIES);
            assertEquals(expectedAllowed, result.allowed(),
                "Case '" + name + "' allowed mismatch; rejections=" + result.rejections());

            if (expectedAllowed) {
                for (JsonNode forbidden : testCase.path("mustNotContain")) {
                    assertFalse(result.sanitizedYaml().contains(forbidden.asString()),
                        "Case '" + name + "' leaked forbidden string: " + forbidden.asString());
                }
                for (JsonNode required : testCase.path("mustContain")) {
                    assertTrue(result.sanitizedYaml().contains(required.asString()),
                        "Case '" + name + "' missing expected string: " + required.asString());
                }
            }
        }
    }

    @Test
    void sanitizerMatchesSharedParityFixture() throws IOException {
        JsonNode cases = loadFixture().path("sanitizerCases");
        assertTrue(cases.isArray() && !cases.isEmpty());

        for (JsonNode testCase : cases) {
            String name = testCase.path("name").asString();
            String input = testCase.path("input").asString();
            String output = EventSanitizer.sanitize(input);

            for (JsonNode forbidden : testCase.path("mustNotContain")) {
                assertFalse(output.contains(forbidden.asString()),
                    "Sanitizer case '" + name + "' leaked: " + forbidden.asString());
            }
            for (JsonNode required : testCase.path("mustContain")) {
                assertTrue(output.contains(required.asString()),
                    "Sanitizer case '" + name + "' lost expected text: " + required.asString());
            }
        }
    }
}
