package com.jsscout;

import java.util.Objects;

/**
 * Immutable finding produced by {@link JsAnalyzer}.
 */
public record Finding(
        FindingCategory category,
        String value,
        String resolvedUrl,
        String sourceUrl,
        String context,
        String authCookie,
        String authHeader
) {
    public Finding {
        Objects.requireNonNull(category, "category must not be null");
        value = value == null ? "" : value;
        resolvedUrl = resolvedUrl == null ? "" : resolvedUrl;
        sourceUrl = sourceUrl == null ? "" : sourceUrl;
        context = context == null ? "" : context;
        authCookie = authCookie == null ? "" : authCookie;
        authHeader = authHeader == null ? "" : authHeader;
    }

    public String dedupeKey() {
        return sourceUrl + "|" + category.name() + "|" + value;
    }

    public boolean hasHttpResolvedUrl() {
        return UrlResolver.isHttpUrl(resolvedUrl);
    }
}
