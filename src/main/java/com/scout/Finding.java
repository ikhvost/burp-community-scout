package com.scout;

import java.util.Objects;

/**
 * Immutable finding produced by {@link JsAnalyzer} or {@link HtmlLinkExtractor}.
 */
public record Finding(
        FindingCategory category,
        String value,
        String resolvedUrl,
        String sourceUrl,
        String context,
        String authCookie,
        String authHeader,
        String probeStatus,
        String probeLength,
        String probeInfo
) {
    public Finding {
        Objects.requireNonNull(category, "category must not be null");
        value = value == null ? "" : value;
        resolvedUrl = resolvedUrl == null ? "" : resolvedUrl;
        sourceUrl = sourceUrl == null ? "" : sourceUrl;
        context = context == null ? "" : context;
        authCookie = authCookie == null ? "" : authCookie;
        authHeader = authHeader == null ? "" : authHeader;
        probeStatus = probeStatus == null ? "" : probeStatus;
        probeLength = probeLength == null ? "" : probeLength;
        probeInfo = probeInfo == null ? "" : probeInfo;
    }

    public Finding(
            FindingCategory category,
            String value,
            String resolvedUrl,
            String sourceUrl,
            String context,
            String authCookie,
            String authHeader
    ) {
        this(category, value, resolvedUrl, sourceUrl, context, authCookie, authHeader, "", "", "");
    }

    public Finding withProbeResult(String status, String length, String info) {
        return new Finding(
                category,
                value,
                resolvedUrl,
                sourceUrl,
                context,
                authCookie,
                authHeader,
                status,
                length,
                info
        );
    }

    public String dedupeKey() {
        if (category == FindingCategory.ENDPOINT
                || category == FindingCategory.HTML_LINK
                || category == FindingCategory.SOURCEMAP) {
            return category.name() + "|" + (resolvedUrl.isBlank() ? value : resolvedUrl);
        }
        return sourceUrl + "|" + category.name() + "|" + value;
    }

    public boolean hasHttpResolvedUrl() {
        return UrlResolver.isHttpUrl(resolvedUrl);
    }
}
