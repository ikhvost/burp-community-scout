package com.scout;

import java.net.URI;
import java.util.Locale;
import java.util.Set;

/**
 * Safe URI resolution and validation helpers without external dependencies.
 */
public final class UrlResolver {

    private static final Set<String> DESTRUCTIVE_PATH_SEGMENTS = Set.of(
            "logout", "log-out", "signout", "sign-out", "logoff",
            "delete", "destroy", "drop", "terminate", "revoke"
    );

    private UrlResolver() {
    }

    /**
     * Resolves a discovered path or URL against the originating JavaScript/HTML URL.
     *
     * @param sourceUrl origin URL of the analyzed asset
     * @param candidate extracted endpoint or reference
     * @return resolved URL string, or empty string if invalid/unresolvable
     */
    public static String resolve(String sourceUrl, String candidate) {
        if (candidate == null) {
            return "";
        }
        String trimmed = candidate.trim();
        if (trimmed.isEmpty()) {
            return "";
        }

        String lower = trimmed.toLowerCase(Locale.ROOT);
        if (lower.startsWith("http://") || lower.startsWith("https://")
                || lower.startsWith("ws://") || lower.startsWith("wss://")) {
            try {
                URI uri = URI.create(trimmed);
                if (uri.getHost() == null || uri.getHost().isBlank()) {
                    return "";
                }
                return uri.normalize().toString();
            } catch (IllegalArgumentException e) {
                return "";
            }
        }

        if (trimmed.startsWith("//")) {
            String scheme = extractScheme(sourceUrl);
            try {
                URI uri = URI.create(scheme + ":" + trimmed);
                if (uri.getHost() == null || uri.getHost().isBlank()) {
                    return "";
                }
                return uri.normalize().toString();
            } catch (IllegalArgumentException e) {
                return "";
            }
        }

        if (sourceUrl == null || sourceUrl.isBlank()) {
            return "";
        }

        try {
            URI baseUri = URI.create(sourceUrl.trim());
            if (!baseUri.isAbsolute()) {
                return "";
            }
            URI resolved = baseUri.resolve(trimmed).normalize();
            if (resolved.getHost() == null || resolved.getHost().isBlank()) {
                return "";
            }
            return resolved.toString();
        } catch (IllegalArgumentException e) {
            return "";
        }
    }

    /**
     * Checks whether the given string is a valid HTTP or HTTPS URL with a host.
     */
    public static boolean isHttpUrl(String url) {
        if (url == null || url.isBlank()) {
            return false;
        }
        try {
            URI uri = URI.create(url.trim());
            String scheme = uri.getScheme();
            return scheme != null
                    && (scheme.equalsIgnoreCase("http") || scheme.equalsIgnoreCase("https"))
                    && uri.getHost() != null
                    && !uri.getHost().isBlank();
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    /**
     * Returns true if both URLs parse cleanly and share the same host (case-insensitive).
     */
    public static boolean isSameHost(String urlA, String urlB) {
        if (urlA == null || urlB == null || urlA.isBlank() || urlB.isBlank()) {
            return false;
        }
        try {
            URI a = URI.create(urlA.trim());
            URI b = URI.create(urlB.trim());
            String hostA = a.getHost();
            String hostB = b.getHost();
            return hostA != null && hostB != null && hostA.equalsIgnoreCase(hostB);
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    /**
     * Checks whether an HTTP/HTTPS URL is safe for automated GET probing/crawling
     * (blocks session-terminating or destructive path segments like /logout or /delete).
     */
    public static boolean isSafeToAutoRequest(String url) {
        if (!isHttpUrl(url)) {
            return false;
        }
        try {
            URI uri = URI.create(url.trim());
            String path = uri.getPath();
            if (path == null || path.isBlank()) {
                return true;
            }
            String[] segments = path.toLowerCase(Locale.ROOT).split("/");
            for (String seg : segments) {
                if (!seg.isEmpty() && DESTRUCTIVE_PATH_SEGMENTS.contains(seg)) {
                    return false;
                }
            }
            return true;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    /**
     * Returns {@code scheme://host[:port]} for an HTTP/HTTPS URL, or empty string if invalid.
     */
    public static String originOf(String url) {
        if (!isHttpUrl(url)) {
            return "";
        }
        try {
            URI uri = URI.create(url.trim());
            String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
            String host = uri.getHost().toLowerCase(Locale.ROOT);
            int port = uri.getPort();
            if (port > 0) {
                return scheme + "://" + host + ":" + port;
            }
            return scheme + "://" + host;
        } catch (IllegalArgumentException e) {
            return "";
        }
    }

    private static String extractScheme(String sourceUrl) {
        if (sourceUrl != null && !sourceUrl.isBlank()) {
            try {
                String scheme = URI.create(sourceUrl.trim()).getScheme();
                if (scheme != null && !scheme.isBlank()) {
                    return scheme.toLowerCase(Locale.ROOT);
                }
            } catch (IllegalArgumentException ignored) {
                // Fall back to https
            }
        }
        return "https";
    }
}
