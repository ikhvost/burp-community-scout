package com.scout;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Pure-Java static analyzer for JavaScript bundles and inline HTML scripts.
 * Extracts endpoints, source maps, DOM XSS sinks/sources, secrets/notes, and interesting parameters.
 */
public class JsAnalyzer {

    public static final int MAX_BODY_CHARS = 5_000_000;
    private static final int MAX_SINK_PER_LABEL = 15;

    private static final Pattern INLINE_SCRIPT_PATTERN = Pattern.compile(
            "<script\\b([^>]*)>(.*?)</script>",
            Pattern.CASE_INSENSITIVE | Pattern.DOTALL
    );
    private static final Pattern SCRIPT_SRC_ATTR_PATTERN = Pattern.compile(
            "\\bsrc\\s*=",
            Pattern.CASE_INSENSITIVE
    );

    private static final Pattern FULL_URL_PATTERN = Pattern.compile(
            "\\b(?:https?|wss?)://[^\\s\"'<>()\\\\`]{3,220}"
    );
    private static final Pattern QUOTED_SLASH_PATH_PATTERN = Pattern.compile(
            "([\"'`])((?:/|\\.\\.?/)[a-zA-Z0-9_\\-./:@?=&%{}$]{2,220})\\1"
    );
    private static final Pattern QUOTED_API_PATH_PATTERN = Pattern.compile(
            "([\"'`])((?:api|v[0-9]{1,2}|graphql|admin|auth|oauth|internal|debug)/[a-zA-Z0-9_\\-./:@?=&%{}$]{1,180}"
                    + "|[a-zA-Z0-9_\\-./]{1,150}\\.(?:json|php|jsp|asp|aspx|do|action)(?:\\?[a-zA-Z0-9_\\-=&%{}$]*)?)\\1"
    );
    private static final Pattern TEMPLATE_LITERAL_ENDPOINT_PATTERN = Pattern.compile(
            "`((?:(?:https?:|wss?:)?//(?:\\$\\{[^}`\\r\\n]{1,60}\\}|[a-zA-Z0-9._:\\-]{1,120})|\\$\\{[^}`\\r\\n]{1,60}\\}|\\.\\.?|)/(?:[a-zA-Z0-9_\\-./:@?=&%]|\\$\\{[^}`\\r\\n]{1,80}\\}){1,240})`"
    );

    private static final Pattern SOURCE_MAP_PATTERN = Pattern.compile(
            "//[#@]\\s*sourceMappingURL=([^\\s'\"]+)"
    );

    private static final List<SinkSpec> DOM_SINK_SPECS = List.of(
            new SinkSpec("innerHTML", Pattern.compile("\\.innerHTML\\b")),
            new SinkSpec("outerHTML", Pattern.compile("\\.outerHTML\\b")),
            new SinkSpec("insertAdjacentHTML", Pattern.compile("\\.insertAdjacentHTML\\b")),
            new SinkSpec("document.write", Pattern.compile("\\bdocument\\.write(?:ln)?\\b")),
            new SinkSpec("dangerouslySetInnerHTML", Pattern.compile("\\bdangerouslySetInnerHTML\\b")),
            new SinkSpec("eval()", Pattern.compile("\\beval\\s*\\(")),
            new SinkSpec("new Function()", Pattern.compile("\\bnew\\s+Function\\s*\\(")),
            new SinkSpec("postMessage()", Pattern.compile("\\.postMessage\\s*\\(")),
            new SinkSpec("message listener", Pattern.compile("\\baddEventListener\\s*\\(\\s*[\"']message[\"']")),
            new SinkSpec("location.hash", Pattern.compile("\\blocation\\.hash\\b")),
            new SinkSpec("location.search", Pattern.compile("\\blocation\\.search\\b")),
            new SinkSpec("window.name", Pattern.compile("\\bwindow\\.name\\b")),
            new SinkSpec("document.domain", Pattern.compile("\\bdocument\\.domain\\b")),
            new SinkSpec("document.cookie", Pattern.compile("\\bdocument\\.cookie\\b")),
            new SinkSpec("jQuery .html()", Pattern.compile("\\.html\\s*\\(")),
            new SinkSpec("string timer eval", Pattern.compile("\\b(?:setTimeout|setInterval)\\s*\\(\\s*[\"'`]"))
    );

    private static final Pattern AWS_KEY_PATTERN = Pattern.compile("\\bAKIA[0-9A-Z]{16}\\b");
    private static final Pattern GOOGLE_KEY_PATTERN = Pattern.compile("\\bAIza[0-9A-Za-z\\-_]{35}\\b");
    private static final Pattern GITHUB_TOKEN_PATTERN = Pattern.compile("\\bgh[pousr]_[A-Za-z0-9_]{36,255}\\b");
    private static final Pattern STRIPE_KEY_PATTERN = Pattern.compile("\\b(?:sk|pk)_(?:live|test)_[0-9a-zA-Z]{16,100}\\b");
    private static final Pattern SLACK_TOKEN_PATTERN = Pattern.compile("\\bxox[baprs]-[0-9a-zA-Z-]{10,120}\\b");
    private static final Pattern JWT_PATTERN = Pattern.compile(
            "\\beyJ[A-Za-z0-9_-]{10,500}\\.eyJ[A-Za-z0-9_-]{10,500}\\.[A-Za-z0-9_-]{10,500}\\b"
    );
    private static final Pattern PRIVATE_KEY_PATTERN = Pattern.compile(
            "-----BEGIN [A-Z ]{0,30}PRIVATE KEY-----"
    );
    private static final Pattern HARDCODED_CRED_PATTERN = Pattern.compile(
            "\\b(api[_-]?key|secret[_-]?key|client[_-]?secret|access[_-]?token|auth[_-]?token|jwt[_-]?secret|private[_-]?key|password|passwd)\\b\\s*[:=]\\s*[\"']([^\"'\\s]{8,120})[\"']",
            Pattern.CASE_INSENSITIVE
    );
    private static final Pattern COMMENT_PATTERN = Pattern.compile(
            "//([^\\r\\n]{4,240})|/\\*([\\s\\S]{4,300}?)\\*/"
    );
    private static final Pattern COMMENT_MARKER_PATTERN = Pattern.compile(
            "\\b(?:TODO|FIXME|HACK|DEBUG|BACKDOOR)\\b",
            Pattern.CASE_INSENSITIVE
    );
    private static final Pattern COMMENT_SENSITIVE_WORD_PATTERN = Pattern.compile(
            "\\b(?:admin|auth|token|secret|pass|password|bypass|vuln|internal|remove)\\b",
            Pattern.CASE_INSENSITIVE
    );

    private static final Pattern QUERY_PARAM_PATTERN = Pattern.compile(
            "[?&]([a-zA-Z_][a-zA-Z0-9_-]{1,35})="
    );
    private static final Pattern SEARCH_PARAMS_METHOD_PATTERN = Pattern.compile(
            "\\.(?:get|set|has|append|delete)\\s*\\(\\s*[\"']([a-zA-Z_][a-zA-Z0-9_-]{1,35})[\"']"
    );
    private static final Pattern OBJECT_KEY_PARAM_PATTERN = Pattern.compile(
            "(?:[\"'`]([a-zA-Z_][a-zA-Z0-9_-]{1,35})[\"'`]|\\b([a-zA-Z_][a-zA-Z0-9_-]{1,35}))\\s*:"
    );

    private static final Set<String> STATIC_EXTENSIONS = Set.of(
            ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp",
            ".woff", ".woff2", ".ttf", ".eot", ".otf",
            ".css", ".scss", ".less",
            ".mp3", ".mp4", ".wav", ".avi", ".mov",
            ".pdf", ".zip", ".tar", ".gz", ".map"
    );

    private static final Set<String> NOISY_MIME_TYPES = Set.of(
            "application/json", "application/xml", "application/javascript",
            "application/x-www-form-urlencoded", "application/octet-stream",
            "application/pdf", "application/zip",
            "text/html", "text/plain", "text/css", "text/javascript", "text/xml", "text/csv",
            "image/png", "image/jpeg", "image/gif", "image/svg+xml", "image/webp"
    );

    private static final Set<String> NOISY_DOMAINS = Set.of(
            "w3.org", "www.w3.org",
            "schemas.microsoft.com", "schemas.openxmlformats.org",
            "mozilla.org", "developer.mozilla.org",
            "reactjs.org", "react.dev", "vuejs.org", "angular.io",
            "fb.me", "jquery.com", "momentjs.com",
            "google-analytics.com", "www.google-analytics.com",
            "googletagmanager.com", "www.googletagmanager.com",
            "fonts.googleapis.com", "fonts.gstatic.com",
            "npmjs.org", "www.npmjs.org", "github.com/facebook",
            "ns.adobe.com", "purl.org", "iec.ch", "www.iec.ch"
    );

    private static final Set<String> PLACEHOLDER_SECRETS = Set.of(
            "example", "your_", "placeholder", "changeme", "undefined", "null", "true", "false",
            "dummy", "test_key", "sample", "insert_here"
    );

    private static final Set<String> SUS_PARAMS = Set.of(
            "redirect", "redirect_uri", "redirect_url", "return", "returnurl", "return_url",
            "next", "url", "uri", "dest", "destination", "target", "goto", "continue",
            "callback", "jsonp", "file", "filename", "filepath", "path", "dir", "folder",
            "template", "page", "view", "include", "doc", "document", "cmd", "exec",
            "command", "query", "search", "filter", "sort", "order", "id", "user_id",
            "userid", "account_id", "accountid", "uid", "productid", "product_id",
            "itemid", "item_id", "orderid", "order_id", "email", "username", "role",
            "roles", "admin", "isadmin", "is_admin", "debug", "test", "dev", "token",
            "csrf", "state", "nonce", "code", "key", "secret", "origin", "host",
            "proxy", "webhook", "endpoint", "src", "href"
    );

    private record SinkSpec(String label, Pattern pattern) {
    }

    /**
     * Computes SHA-256 hex digest for deduplicating identical JS bundles.
     */
    public static String sha256Hex(String input) {
        String safe = input == null ? "" : input;
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(safe.getBytes(StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder(hash.length * 2);
            for (byte b : hash) {
                hex.append(Character.forDigit((b >> 4) & 0xF, 16));
                hex.append(Character.forDigit(b & 0xF, 16));
            }
            return hex.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    /**
     * Extracts non-empty inline {@code <script>} blocks from HTML bodies.
     */
    public static List<String> extractInlineScripts(String html) {
        List<String> scripts = new ArrayList<>();
        if (html == null || html.isBlank()) {
            return scripts;
        }
        String bounded = html.length() > MAX_BODY_CHARS ? html.substring(0, MAX_BODY_CHARS) : html;
        Matcher matcher = INLINE_SCRIPT_PATTERN.matcher(bounded);
        while (matcher.find()) {
            String attrs = matcher.group(1);
            String body = matcher.group(2);
            if (body == null || body.isBlank()) {
                continue;
            }
            if (attrs != null && SCRIPT_SRC_ATTR_PATTERN.matcher(attrs).find() && body.trim().isEmpty()) {
                continue;
            }
            scripts.add(body);
        }
        return scripts;
    }

    /**
     * Analyzes JavaScript source text and returns deduplicated findings in discovery order.
     */
    public List<Finding> analyze(String sourceUrl, String jsContent, String authCookie, String authHeader) {
        if (jsContent == null || jsContent.isBlank()) {
            return List.of();
        }
        String safeSource = sourceUrl == null ? "" : sourceUrl.trim();
        String body = jsContent.length() > MAX_BODY_CHARS
                ? jsContent.substring(0, MAX_BODY_CHARS)
                : jsContent;

        Map<String, Finding> unique = new LinkedHashMap<>();

        extractEndpoints(safeSource, body, authCookie, authHeader, unique);
        extractSourceMaps(safeSource, body, authCookie, authHeader, unique);
        extractDomSinks(safeSource, body, authCookie, authHeader, unique);
        extractSecretsAndNotes(safeSource, body, authCookie, authHeader, unique);
        extractSusParams(safeSource, body, authCookie, authHeader, unique);

        return List.copyOf(unique.values());
    }

    private void extractEndpoints(
            String sourceUrl,
            String body,
            String authCookie,
            String authHeader,
            Map<String, Finding> unique
    ) {
        Matcher fullUrlMatcher = FULL_URL_PATTERN.matcher(body);
        while (fullUrlMatcher.find()) {
            String candidate = trimTrailingPunctuation(fullUrlMatcher.group());
            if (!isNoisyEndpoint(candidate)) {
                String resolved = UrlResolver.resolve(sourceUrl, candidate);
                addFinding(unique, new Finding(
                        FindingCategory.ENDPOINT,
                        candidate,
                        resolved,
                        sourceUrl,
                        snippet(body, fullUrlMatcher.start(), fullUrlMatcher.end()),
                        authCookie,
                        authHeader
                ));
            }
        }

        Matcher slashPathMatcher = QUOTED_SLASH_PATH_PATTERN.matcher(body);
        while (slashPathMatcher.find()) {
            String candidate = slashPathMatcher.group(2);
            if (!isNoisyEndpoint(candidate)) {
                String resolved = UrlResolver.resolve(sourceUrl, candidate);
                addFinding(unique, new Finding(
                        FindingCategory.ENDPOINT,
                        candidate,
                        resolved,
                        sourceUrl,
                        snippet(body, slashPathMatcher.start(), slashPathMatcher.end()),
                        authCookie,
                        authHeader
                ));
            }
        }

        Matcher apiPathMatcher = QUOTED_API_PATH_PATTERN.matcher(body);
        while (apiPathMatcher.find()) {
            String candidate = apiPathMatcher.group(2);
            if (!isNoisyEndpoint(candidate)) {
                String resolved = UrlResolver.resolve(sourceUrl, candidate);
                addFinding(unique, new Finding(
                        FindingCategory.ENDPOINT,
                        candidate,
                        resolved,
                        sourceUrl,
                        snippet(body, apiPathMatcher.start(), apiPathMatcher.end()),
                        authCookie,
                        authHeader
                ));
            }
        }

        Matcher templateMatcher = TEMPLATE_LITERAL_ENDPOINT_PATTERN.matcher(body);
        while (templateMatcher.find()) {
            String candidate = templateMatcher.group(1);
            if (!isNoisyEndpoint(candidate)) {
                String resolved = UrlResolver.resolve(sourceUrl, candidate);
                addFinding(unique, new Finding(
                        FindingCategory.ENDPOINT,
                        candidate,
                        resolved,
                        sourceUrl,
                        snippet(body, templateMatcher.start(), templateMatcher.end()),
                        authCookie,
                        authHeader
                ));
            }
        }
    }

    private void extractSourceMaps(
            String sourceUrl,
            String body,
            String authCookie,
            String authHeader,
            Map<String, Finding> unique
    ) {
        Matcher matcher = SOURCE_MAP_PATTERN.matcher(body);
        while (matcher.find()) {
            String mapRef = trimTrailingPunctuation(matcher.group(1));
            if (mapRef.isBlank() || mapRef.toLowerCase(Locale.ROOT).startsWith("data:")) {
                continue;
            }
            String resolved = UrlResolver.resolve(sourceUrl, mapRef);
            addFinding(unique, new Finding(
                    FindingCategory.SOURCEMAP,
                    mapRef,
                    resolved,
                    sourceUrl,
                    snippet(body, matcher.start(), matcher.end()),
                    authCookie,
                    authHeader
            ));
        }
    }

    private void extractDomSinks(
            String sourceUrl,
            String body,
            String authCookie,
            String authHeader,
            Map<String, Finding> unique
    ) {
        Map<String, Integer> countsByLabel = new HashMap<>();
        for (SinkSpec spec : DOM_SINK_SPECS) {
            Matcher matcher = spec.pattern().matcher(body);
            while (matcher.find()) {
                int count = countsByLabel.getOrDefault(spec.label(), 0);
                if (count >= MAX_SINK_PER_LABEL) {
                    break;
                }
                String ctx = snippet(body, matcher.start(), matcher.end());
                String shortCtx = ctx.length() > 60 ? ctx.substring(0, 60) + "..." : ctx;
                Finding finding = new Finding(
                        FindingCategory.DOM_SINK,
                        spec.label() + ": " + shortCtx,
                        "",
                        sourceUrl,
                        ctx,
                        authCookie,
                        authHeader
                );
                if (addFinding(unique, finding)) {
                    countsByLabel.put(spec.label(), count + 1);
                }
            }
        }
    }

    private void extractSecretsAndNotes(
            String sourceUrl,
            String body,
            String authCookie,
            String authHeader,
            Map<String, Finding> unique
    ) {
        matchSimpleSecret(sourceUrl, body, AWS_KEY_PATTERN, "AWS Key", authCookie, authHeader, unique);
        matchSimpleSecret(sourceUrl, body, GOOGLE_KEY_PATTERN, "Google API Key", authCookie, authHeader, unique);
        matchSimpleSecret(sourceUrl, body, GITHUB_TOKEN_PATTERN, "GitHub Token", authCookie, authHeader, unique);
        matchSimpleSecret(sourceUrl, body, STRIPE_KEY_PATTERN, "Stripe Key", authCookie, authHeader, unique);
        matchSimpleSecret(sourceUrl, body, SLACK_TOKEN_PATTERN, "Slack Token", authCookie, authHeader, unique);
        matchSimpleSecret(sourceUrl, body, JWT_PATTERN, "JWT", authCookie, authHeader, unique);
        matchSimpleSecret(sourceUrl, body, PRIVATE_KEY_PATTERN, "Private Key", authCookie, authHeader, unique);

        Matcher credMatcher = HARDCODED_CRED_PATTERN.matcher(body);
        while (credMatcher.find()) {
            String keyName = credMatcher.group(1);
            String secretVal = credMatcher.group(2);
            if (isPlaceholderSecret(secretVal)) {
                continue;
            }
            addFinding(unique, new Finding(
                    FindingCategory.SECRET,
                    keyName + " = " + maskIfLong(secretVal),
                    "",
                    sourceUrl,
                    snippet(body, credMatcher.start(), credMatcher.end()),
                    authCookie,
                    authHeader
            ));
        }

        Matcher commentMatcher = COMMENT_PATTERN.matcher(body);
        while (commentMatcher.find()) {
            String commentBody = commentMatcher.group(1) != null
                    ? commentMatcher.group(1)
                    : commentMatcher.group(2);
            if (commentBody == null) {
                continue;
            }
            String cleaned = commentBody.replaceAll("\\s+", " ").trim();
            if (COMMENT_MARKER_PATTERN.matcher(cleaned).find()
                    && COMMENT_SENSITIVE_WORD_PATTERN.matcher(cleaned).find()) {
                String label = cleaned.length() > 90 ? cleaned.substring(0, 90) + "..." : cleaned;
                addFinding(unique, new Finding(
                        FindingCategory.SECRET,
                        "Note: " + label,
                        "",
                        sourceUrl,
                        cleaned,
                        authCookie,
                        authHeader
                ));
            }
        }
    }

    private void matchSimpleSecret(
            String sourceUrl,
            String body,
            Pattern pattern,
            String label,
            String authCookie,
            String authHeader,
            Map<String, Finding> unique
    ) {
        Matcher matcher = pattern.matcher(body);
        while (matcher.find()) {
            String match = matcher.group();
            addFinding(unique, new Finding(
                    FindingCategory.SECRET,
                    label + ": " + maskIfLong(match),
                    "",
                    sourceUrl,
                    snippet(body, matcher.start(), matcher.end()),
                    authCookie,
                    authHeader
            ));
        }
    }

    private void extractSusParams(
            String sourceUrl,
            String body,
            String authCookie,
            String authHeader,
            Map<String, Finding> unique
    ) {
        recordSusMatch(sourceUrl, body, QUERY_PARAM_PATTERN, 1, authCookie, authHeader, unique);
        recordSusMatch(sourceUrl, body, SEARCH_PARAMS_METHOD_PATTERN, 1, authCookie, authHeader, unique);

        Matcher objMatcher = OBJECT_KEY_PARAM_PATTERN.matcher(body);
        while (objMatcher.find()) {
            String param = objMatcher.group(1) != null ? objMatcher.group(1) : objMatcher.group(2);
            if (param != null && SUS_PARAMS.contains(param.toLowerCase(Locale.ROOT))) {
                addFinding(unique, new Finding(
                        FindingCategory.PARAM,
                        param,
                        "",
                        sourceUrl,
                        snippet(body, objMatcher.start(), objMatcher.end()),
                        authCookie,
                        authHeader
                ));
            }
        }
    }

    private void recordSusMatch(
            String sourceUrl,
            String body,
            Pattern pattern,
            int groupIndex,
            String authCookie,
            String authHeader,
            Map<String, Finding> unique
    ) {
        Matcher matcher = pattern.matcher(body);
        while (matcher.find()) {
            String param = matcher.group(groupIndex);
            if (param != null && SUS_PARAMS.contains(param.toLowerCase(Locale.ROOT))) {
                addFinding(unique, new Finding(
                        FindingCategory.PARAM,
                        param,
                        "",
                        sourceUrl,
                        snippet(body, matcher.start(), matcher.end()),
                        authCookie,
                        authHeader
                ));
            }
        }
    }

    static boolean isNoisyEndpoint(String raw) {
        if (raw == null || raw.isBlank()) {
            return true;
        }
        String candidate = raw.trim();
        String lower = candidate.toLowerCase(Locale.ROOT);

        if (candidate.equals("/") || candidate.equals("//") || candidate.length() < 2) {
            return true;
        }
        for (int i = 0; i < candidate.length(); i++) {
            char ch = candidate.charAt(i);
            if (ch < 0x20 || ch == 0x7F) {
                return true;
            }
        }
        if (candidate.contains("<") || candidate.contains(">")) {
            return true;
        }
        if (lower.startsWith("//") && !lower.startsWith("//api") && candidate.contains(" ")) {
            return true;
        }
        if (lower.contains("node_modules/")) {
            return true;
        }
        if (lower.matches("^(?:mm/dd/yyyy|dd/mm/yyyy|yyyy/mm/dd|hh:mm:ss).*")) {
            return true;
        }
        if (NOISY_MIME_TYPES.contains(lower)
                || lower.startsWith("image/")
                || lower.startsWith("audio/")
                || lower.startsWith("video/")
                || lower.startsWith("font/")
                || lower.startsWith("multipart/")) {
            return true;
        }

        String pathWithoutQuery = stripQueryAndFragment(lower);
        for (String ext : STATIC_EXTENSIONS) {
            if (pathWithoutQuery.endsWith(ext)) {
                return true;
            }
        }

        for (String domain : NOISY_DOMAINS) {
            if (lower.contains("://" + domain) || lower.contains("." + domain)) {
                return true;
            }
        }

        // Filter comment-like slash prefixes such as "// something", while allowing "//${host}/..."
        return candidate.startsWith("//")
                && candidate.length() > 2
                && candidate.charAt(2) != '$'
                && !Character.isLetterOrDigit(candidate.charAt(2));
    }

    private static boolean isPlaceholderSecret(String value) {
        if (value == null || value.isBlank()) {
            return true;
        }
        String lower = value.toLowerCase(Locale.ROOT);
        for (String placeholder : PLACEHOLDER_SECRETS) {
            if (lower.contains(placeholder)) {
                return true;
            }
        }
        // Reject repeated single-char masks like "********" or "xxxxxxxx"
        char first = value.charAt(0);
        boolean allSame = true;
        for (int i = 1; i < value.length(); i++) {
            if (value.charAt(i) != first) {
                allSame = false;
                break;
            }
        }
        return allSame;
    }

    private static String maskIfLong(String value) {
        if (value.length() <= 60) {
            return value;
        }
        return value.substring(0, 57) + "...";
    }

    private static String stripQueryAndFragment(String input) {
        int q = input.indexOf('?');
        int h = input.indexOf('#');
        int cut = -1;
        if (q >= 0 && h >= 0) {
            cut = Math.min(q, h);
        } else if (q >= 0) {
            cut = q;
        } else if (h >= 0) {
            cut = h;
        }
        return cut >= 0 ? input.substring(0, cut) : input;
    }

    private static String trimTrailingPunctuation(String input) {
        int end = input.length();
        while (end > 0) {
            char ch = input.charAt(end - 1);
            if (ch == '.' || ch == ',' || ch == ';' || ch == ')') {
                end--;
            } else {
                break;
            }
        }
        return input.substring(0, end);
    }

    private static String snippet(String body, int start, int end) {
        int from = Math.max(0, start - 50);
        int to = Math.min(body.length(), end + 70);
        String raw = body.substring(from, to).replaceAll("\\s+", " ").trim();
        if (raw.length() > 140) {
            return raw.substring(0, 140) + "...";
        }
        return raw;
    }

    private static boolean addFinding(Map<String, Finding> unique, Finding finding) {
        String key = finding.dedupeKey();
        if (unique.containsKey(key)) {
            return false;
        }
        unique.put(key, finding);
        return true;
    }
}
