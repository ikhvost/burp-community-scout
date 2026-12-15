package com.scout;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class JsAnalyzerTest {

    private static final String SOURCE = "https://target.tld/static/app.bundle.js";
    private final JsAnalyzer analyzer = new JsAnalyzer();

    @Test
    void extractsValidEndpointsAndFiltersNoise() {
        String js = """
                const users = "/api/v2/users/profile";
                const auth = "api/v1/login";
                const full = "https://api.target.tld/graphql";
                const ws = "wss://rt.target.tld/socket";
                const img = "/assets/logo.png";
                const css = "/styles/main.css";
                const mime = "application/json";
                const spec = "http://www.w3.org/2000/svg";
                const nm = "./node_modules/lodash/index.js";
                const fmt = "MM/DD/YYYY";
                """;

        List<Finding> findings = analyzer.analyze(SOURCE, js, "", "");
        List<String> endpoints = findings.stream()
                .filter(f -> f.category() == FindingCategory.ENDPOINT)
                .map(Finding::value)
                .toList();

        assertTrue(endpoints.contains("/api/v2/users/profile"));
        assertTrue(endpoints.contains("api/v1/login"));
        assertTrue(endpoints.contains("https://api.target.tld/graphql"));
        assertTrue(endpoints.contains("wss://rt.target.tld/socket"));

        assertFalse(endpoints.contains("/assets/logo.png"));
        assertFalse(endpoints.contains("/styles/main.css"));
        assertFalse(endpoints.contains("application/json"));
        assertFalse(endpoints.contains("http://www.w3.org/2000/svg"));
        assertFalse(endpoints.contains("./node_modules/lodash/index.js"));
        assertFalse(endpoints.contains("MM/DD/YYYY"));
    }

    @Test
    void extractsAndResolvesSourceMapIgnoringInlineDataUri() {
        String js = """
                console.log("ok");
                //# sourceMappingURL=app.bundle.js.map
                //# sourceMappingURL=data:application/json;base64,eyJ2ZXJzaW9uIjozfQ==
                """;

        List<Finding> maps = analyzer.analyze(SOURCE, js, "", "").stream()
                .filter(f -> f.category() == FindingCategory.SOURCEMAP)
                .toList();

        assertEquals(1, maps.size());
        assertEquals("app.bundle.js.map", maps.get(0).value());
        assertEquals("https://target.tld/static/app.bundle.js.map", maps.get(0).resolvedUrl());
    }

    @Test
    void extractsDomXssSinksAndSources() {
        String js = """
                function render(msg) {
                    const hashVal = location.hash;
                    el.innerHTML = hashVal;
                    eval(msg);
                    window.postMessage(msg, "*");
                    return { dangerouslySetInnerHTML: { __html: msg } };
                }
                """;

        List<String> sinks = analyzer.analyze(SOURCE, js, "", "").stream()
                .filter(f -> f.category() == FindingCategory.DOM_SINK)
                .map(Finding::value)
                .toList();

        assertTrue(sinks.stream().anyMatch(v -> v.startsWith("location.hash:")));
        assertTrue(sinks.stream().anyMatch(v -> v.startsWith("innerHTML:")));
        assertTrue(sinks.stream().anyMatch(v -> v.startsWith("eval():")));
        assertTrue(sinks.stream().anyMatch(v -> v.startsWith("postMessage():")));
        assertTrue(sinks.stream().anyMatch(v -> v.startsWith("dangerouslySetInnerHTML:")));
    }

    @Test
    void extractsSecretsAndSensitiveCommentsWhileIgnoringPlaceholders() {
        String js = """
                const aws = "AKIA1234567890ABCDEF";
                const token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
                const api_key = "real_prod_secret_987654321";
                const dummy = { apiKey: "your_api_key_here" };
                // TODO: remove hardcoded admin auth bypass before release
                """;

        List<String> secrets = analyzer.analyze(SOURCE, js, "", "").stream()
                .filter(f -> f.category() == FindingCategory.SECRET)
                .map(Finding::value)
                .toList();

        assertTrue(secrets.stream().anyMatch(v -> v.contains("AKIA1234567890ABCDEF")));
        assertTrue(secrets.stream().anyMatch(v -> v.startsWith("JWT:")));
        assertTrue(secrets.stream().anyMatch(v -> v.contains("real_prod_secret_987654321")));
        assertTrue(secrets.stream().anyMatch(v -> v.startsWith("Note:") && v.contains("bypass")));
        assertFalse(secrets.stream().anyMatch(v -> v.contains("your_api_key_here")));
    }

    @Test
    void extractsSusParameters() {
        String js = """
                const next = "/auth/login?redirect_url=/dashboard";
                const params = new URLSearchParams(window.location.search);
                const f = params.get('file');
                const opts = { isAdmin: false, debug: true };
                """;

        List<String> params = analyzer.analyze(SOURCE, js, "", "").stream()
                .filter(f -> f.category() == FindingCategory.PARAM)
                .map(Finding::value)
                .toList();

        assertTrue(params.contains("redirect_url"));
        assertTrue(params.contains("file"));
        assertTrue(params.contains("isAdmin"));
        assertTrue(params.contains("debug"));
    }

    @Test
    void extractsInlineScriptsFromHtmlIgnoringExternalTags() {
        String html = """
                <html>
                  <head><script src="/static/vendor.js"></script></head>
                  <body>
                    <script>const api = "/api/v1/secret";</script>
                  </body>
                </html>
                """;

        List<String> scripts = JsAnalyzer.extractInlineScripts(html);
        assertEquals(1, scripts.size());
        assertTrue(scripts.get(0).contains("/api/v1/secret"));
    }

    @Test
    void sha256HexIsDeterministic() {
        String h1 = JsAnalyzer.sha256Hex("console.log(1);");
        String h2 = JsAnalyzer.sha256Hex("console.log(1);");
        String h3 = JsAnalyzer.sha256Hex("console.log(2);");

        assertEquals(64, h1.length());
        assertEquals(h1, h2);
        assertNotEquals(h1, h3);
    }

    @Test
    void extractsJsTemplateLiteralEndpointsAndResolvesPlaceholders() {
        String js = "fetch(`/api/products/${productId}/price`).then(r => r.json());";

        List<Finding> endpoints = analyzer.analyze(SOURCE, js, "", "").stream()
                .filter(f -> f.category() == FindingCategory.ENDPOINT)
                .toList();

        assertTrue(endpoints.stream().anyMatch(f ->
                "/api/products/${productId}/price".equals(f.value())
                        && "https://target.tld/api/products/1/price".equals(f.resolvedUrl())
        ));
    }

    @Test
    void rejectsControlCharsAndBinaryMetadataDomains() {
        String binaryLike = "http://ns.adobe.com/xap/1.0/\u0000 http://www.iec.ch\u0000IEC http://purl.org/dc/elements/1.1/";

        List<Finding> endpoints = analyzer.analyze(SOURCE, binaryLike, "", "").stream()
                .filter(f -> f.category() == FindingCategory.ENDPOINT)
                .toList();

        assertTrue(endpoints.isEmpty());
    }

    @Test
    void extractsDynamicHostAndOriginTemplateLiteralsAndIgnoresMessageTemplates() {
        String js = """
                const handleResponse = (target) => (response) => {
                    if (response.error) {
                        showErrorMessage(target, `Failed to get price: ${response.type}: ${response.error} (${response.code})`);
                    }
                };
                const loadPricing = (productId) => {
                    const url = new URL(location);
                    fetch(`//${url.host}/api/products/${encodeURIComponent(productId)}/price`)
                        .then(res => res.json());
                };
                const callUsers = (id) => fetch(`${location.origin}/api/v1/users/${id}`);
                """;

        List<Finding> endpoints = analyzer.analyze(SOURCE, js, "", "").stream()
                .filter(f -> f.category() == FindingCategory.ENDPOINT)
                .toList();

        assertTrue(endpoints.stream().anyMatch(f ->
                "//${url.host}/api/products/${encodeURIComponent(productId)}/price".equals(f.value())
                        && "https://target.tld/api/products/1/price".equals(f.resolvedUrl())
        ));
        assertTrue(endpoints.stream().anyMatch(f ->
                "${location.origin}/api/v1/users/${id}".equals(f.value())
                        && "https://target.tld/api/v1/users/1".equals(f.resolvedUrl())
        ));
        assertFalse(endpoints.stream().anyMatch(f -> f.value().contains("Failed to get price")));
    }
}
