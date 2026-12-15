package com.scout;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Pure-Java extractor for links, forms, scripts, robots.txt directives,
 * sitemap.xml URLs, and HTML page titles.
 */
public class HtmlLinkExtractor {

    private static final Pattern HREF_PATTERN = Pattern.compile(
            "\\bhref\\s*=\\s*(?:\"([^\"<>]{1,250})\"|'([^'<>]{1,250})')",
            Pattern.CASE_INSENSITIVE
    );
    private static final Pattern FORM_TAG_PATTERN = Pattern.compile(
            "<form\\b([^>]*)>",
            Pattern.CASE_INSENSITIVE | Pattern.DOTALL
    );
    private static final Pattern ACTION_ATTR_PATTERN = Pattern.compile(
            "\\baction\\s*=\\s*(?:\"([^\"<>]{1,250})\"|'([^'<>]{1,250})')",
            Pattern.CASE_INSENSITIVE
    );
    private static final Pattern METHOD_ATTR_PATTERN = Pattern.compile(
            "\\bmethod\\s*=\\s*(?:\"([a-zA-Z]{1,10})\"|'([a-zA-Z]{1,10})'|([a-zA-Z]{1,10}))",
            Pattern.CASE_INSENSITIVE
    );
    private static final Pattern EMBED_TAG_PATTERN = Pattern.compile(
            "<(script|iframe|frame|object)\\b([^>]*)>",
            Pattern.CASE_INSENSITIVE | Pattern.DOTALL
    );
    private static final Pattern SRC_ATTR_PATTERN = Pattern.compile(
            "\\bsrc\\s*=\\s*(?:\"([^\"<>]{1,250})\"|'([^'<>]{1,250})')",
            Pattern.CASE_INSENSITIVE
    );
    private static final Pattern DATA_ATTR_PATTERN = Pattern.compile(
            "\\bdata\\s*=\\s*(?:\"([^\"<>]{1,250})\"|'([^'<>]{1,250})')",
            Pattern.CASE_INSENSITIVE
    );

    private static final Pattern ROBOTS_LINE_PATTERN = Pattern.compile(
            "^(Disallow|Allow|Sitemap)\\s*:\\s*(\\S+)",
            Pattern.CASE_INSENSITIVE
    );
    private static final Pattern SITEMAP_LOC_PATTERN = Pattern.compile(
            "<loc>\\s*([^<\\s]{1,300})\\s*</loc>",
            Pattern.CASE_INSENSITIVE
    );
    private static final Pattern TITLE_PATTERN = Pattern.compile(
            "<title[^>]*>(.*?)</title>",
            Pattern.CASE_INSENSITIVE | Pattern.DOTALL
    );

    private static final Set<String> IGNORED_STATIC_EXTENSIONS = Set.of(
            ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp",
            ".woff", ".woff2", ".ttf", ".eot", ".otf",
            ".css", ".scss", ".less",
            ".mp3", ".mp4", ".wav", ".avi", ".mov",
            ".pdf", ".zip", ".tar", ".gz"
    );

    public List<Finding> extractHtmlLinks(
            String sourceUrl,
            String html,
            String authCookie,
            String authHeader
    ) {
        if (html == null || html.isBlank()) {
            return List.of();
        }
        String safeSource = sourceUrl == null ? "" : sourceUrl.trim();
        String body = html.length() > JsAnalyzer.MAX_BODY_CHARS
                ? html.substring(0, JsAnalyzer.MAX_BODY_CHARS)
                : html;

        Map<String, Finding> unique = new LinkedHashMap<>();

        Matcher hrefMatcher = HREF_PATTERN.matcher(body);
        while (hrefMatcher.find()) {
            String raw = firstNonNull(hrefMatcher.group(1), hrefMatcher.group(2));
            addCandidate(unique, safeSource, raw, raw, "HTML href", authCookie, authHeader);
        }

        Matcher formMatcher = FORM_TAG_PATTERN.matcher(body);
        while (formMatcher.find()) {
            String attrs = formMatcher.group(1);
            Matcher actionMatcher = ACTION_ATTR_PATTERN.matcher(attrs);
            if (!actionMatcher.find()) {
                continue;
            }
            String action = firstNonNull(actionMatcher.group(1), actionMatcher.group(2));
            String method = "GET";
            Matcher methodMatcher = METHOD_ATTR_PATTERN.matcher(attrs);
            if (methodMatcher.find()) {
                String m = firstNonNull(
                        methodMatcher.group(1),
                        firstNonNull(methodMatcher.group(2), methodMatcher.group(3))
                );
                if (m != null && !m.isBlank()) {
                    method = m.trim().toUpperCase(Locale.ROOT);
                }
            }
            String display = "Form [" + method + "] " + (action == null ? "" : action.trim());
            addCandidate(unique, safeSource, action, display, "<form method=" + method + ">", authCookie, authHeader);
        }

        Matcher embedMatcher = EMBED_TAG_PATTERN.matcher(body);
        while (embedMatcher.find()) {
            String tag = embedMatcher.group(1).toLowerCase(Locale.ROOT);
            String attrs = embedMatcher.group(2);
            Matcher attrMatcher = "object".equals(tag)
                    ? DATA_ATTR_PATTERN.matcher(attrs)
                    : SRC_ATTR_PATTERN.matcher(attrs);
            if (attrMatcher.find()) {
                String raw = firstNonNull(attrMatcher.group(1), attrMatcher.group(2));
                addCandidate(unique, safeSource, raw, raw, "<" + tag + ">", authCookie, authHeader);
            }
        }

        return List.copyOf(unique.values());
    }

    public List<Finding> extractRobotsPaths(
            String sourceUrl,
            String robotsBody,
            String authCookie,
            String authHeader
    ) {
        if (robotsBody == null || robotsBody.isBlank()) {
            return List.of();
        }
        String safeSource = sourceUrl == null ? "" : sourceUrl.trim();
        Map<String, Finding> unique = new LinkedHashMap<>();

        String[] lines = robotsBody.split("\\r?\\n");
        for (String rawLine : lines) {
            int hashIdx = rawLine.indexOf('#');
            String noComment = (hashIdx >= 0 ? rawLine.substring(0, hashIdx) : rawLine).trim();
            if (noComment.isEmpty()) {
                continue;
            }
            Matcher m = ROBOTS_LINE_PATTERN.matcher(noComment);
            if (!m.find()) {
                continue;
            }
            String directive = m.group(1);
            String path = m.group(2).trim();
            if (!"sitemap".equalsIgnoreCase(directive)) {
                // Strip wildcard suffixes often used in robots.txt rules
                path = path.replaceAll("[*$]+$", "");
                int starIdx = path.indexOf('*');
                if (starIdx >= 0) {
                    path = path.substring(0, starIdx);
                }
            }
            if (path.isBlank() || "/".equals(path)) {
                continue;
            }
            String resolved = UrlResolver.resolve(safeSource, path);
            if (resolved.isEmpty()) {
                continue;
            }
            Finding finding = new Finding(
                    FindingCategory.HTML_LINK,
                    path,
                    resolved,
                    safeSource,
                    "robots.txt: " + noComment,
                    authCookie,
                    authHeader
            );
            unique.putIfAbsent(finding.dedupeKey(), finding);
        }
        return List.copyOf(unique.values());
    }

    public List<Finding> extractSitemapUrls(
            String sourceUrl,
            String xmlBody,
            String authCookie,
            String authHeader
    ) {
        if (xmlBody == null || xmlBody.isBlank()) {
            return List.of();
        }
        String safeSource = sourceUrl == null ? "" : sourceUrl.trim();
        Map<String, Finding> unique = new LinkedHashMap<>();

        Matcher m = SITEMAP_LOC_PATTERN.matcher(xmlBody);
        while (m.find()) {
            String loc = m.group(1).trim();
            String resolved = UrlResolver.resolve(safeSource, loc);
            if (resolved.isEmpty()) {
                continue;
            }
            Finding finding = new Finding(
                    FindingCategory.HTML_LINK,
                    loc,
                    resolved,
                    safeSource,
                    "sitemap.xml",
                    authCookie,
                    authHeader
            );
            unique.putIfAbsent(finding.dedupeKey(), finding);
        }
        return List.copyOf(unique.values());
    }

    public static String extractPageTitle(String html) {
        if (html == null || html.isBlank()) {
            return "";
        }
        Matcher m = TITLE_PATTERN.matcher(html);
        if (!m.find()) {
            return "";
        }
        String cleaned = m.group(1).replaceAll("\\s+", " ").trim();
        if (cleaned.length() > 70) {
            return cleaned.substring(0, 67) + "...";
        }
        return cleaned;
    }

    private void addCandidate(
            Map<String, Finding> unique,
            String sourceUrl,
            String rawTarget,
            String displayValue,
            String context,
            String authCookie,
            String authHeader
    ) {
        if (rawTarget == null) {
            return;
        }
        String trimmed = rawTarget.trim();
        if (trimmed.isEmpty() || isIgnoredSchemeOrNoise(trimmed)) {
            return;
        }
        String resolved = UrlResolver.resolve(sourceUrl, trimmed);
        if (resolved.isEmpty()) {
            return;
        }
        Finding finding = new Finding(
                FindingCategory.HTML_LINK,
                displayValue == null ? trimmed : displayValue.trim(),
                resolved,
                sourceUrl,
                context,
                authCookie,
                authHeader
        );
        unique.putIfAbsent(finding.dedupeKey(), finding);
    }

    private static boolean isIgnoredSchemeOrNoise(String candidate) {
        String lower = candidate.toLowerCase(Locale.ROOT);
        if (lower.startsWith("#")
                || lower.startsWith("javascript:")
                || lower.startsWith("mailto:")
                || lower.startsWith("tel:")
                || lower.startsWith("data:")
                || lower.startsWith("blob:")
                || lower.startsWith("about:")) {
            return true;
        }
        String noQuery = stripQueryAndFragment(lower);
        for (String ext : IGNORED_STATIC_EXTENSIONS) {
            if (noQuery.endsWith(ext)) {
                return true;
            }
        }
        return false;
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

    private static String firstNonNull(String a, String b) {
        return a != null ? a : b;
    }
}
