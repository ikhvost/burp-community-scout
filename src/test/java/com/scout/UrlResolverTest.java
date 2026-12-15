package com.scout;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class UrlResolverTest {

    private static final String BASE = "https://app.example.com/static/js/main.js";

    @Test
    void resolvesRootRelativePath() {
        assertEquals(
                "https://app.example.com/api/v1/users",
                UrlResolver.resolve(BASE, "/api/v1/users")
        );
    }

    @Test
    void resolvesDotRelativePaths() {
        assertEquals(
                "https://app.example.com/static/js/chunks/app.js.map",
                UrlResolver.resolve(BASE, "./chunks/app.js.map")
        );
        assertEquals(
                "https://app.example.com/static/admin",
                UrlResolver.resolve(BASE, "../admin")
        );
    }

    @Test
    void resolvesProtocolRelativePathUsingSourceScheme() {
        assertEquals(
                "https://api.example.com/v2",
                UrlResolver.resolve(BASE, "//api.example.com/v2")
        );
        assertEquals(
                "http://cdn.example.com/app.js",
                UrlResolver.resolve("http://app.example.com/index.html", "//cdn.example.com/app.js")
        );
    }

    @Test
    void preservesFullHttpAndWebSocketUrls() {
        assertEquals(
                "https://auth.example.com/oauth/token",
                UrlResolver.resolve(BASE, "https://auth.example.com/oauth/token")
        );
        assertEquals(
                "wss://ws.example.com/stream",
                UrlResolver.resolve(BASE, "wss://ws.example.com/stream")
        );
    }

    @Test
    void handlesInvalidUrisSafely() {
        assertEquals("", UrlResolver.resolve(BASE, "http://[invalid host"));
        assertEquals("", UrlResolver.resolve(BASE, ""));
        assertEquals("", UrlResolver.resolve(BASE, null));
    }

    @Test
    void validatesHttpUrlsAndSameHost() {
        assertTrue(UrlResolver.isHttpUrl("https://app.example.com/api/me"));
        assertTrue(UrlResolver.isHttpUrl("http://localhost:8080/test"));
        assertFalse(UrlResolver.isHttpUrl("wss://ws.example.com/stream"));
        assertFalse(UrlResolver.isHttpUrl("/api/me"));
        assertFalse(UrlResolver.isHttpUrl(""));

        assertTrue(UrlResolver.isSameHost(
                "https://APP.example.com/static/app.js",
                "https://app.example.com/api/users"
        ));
        assertFalse(UrlResolver.isSameHost(
                "https://cdn.example.com/app.js",
                "https://api.example.com/users"
        ));
    }

    @Test
    void blocksDestructivePathsInAutoRequestSafetyCheck() {
        assertTrue(UrlResolver.isSafeToAutoRequest("https://app.example.com/api/v1/users"));
        assertTrue(UrlResolver.isSafeToAutoRequest("https://app.example.com/admin/settings"));
        assertFalse(UrlResolver.isSafeToAutoRequest("https://app.example.com/logout"));
        assertFalse(UrlResolver.isSafeToAutoRequest("https://app.example.com/auth/sign-out"));
        assertFalse(UrlResolver.isSafeToAutoRequest("https://app.example.com/account/delete"));
        assertFalse(UrlResolver.isSafeToAutoRequest("https://app.example.com/image/product.jpg"));
        assertFalse(UrlResolver.isSafeToAutoRequest("https://app.example.com/assets/logo.png?v=1"));
        assertFalse(UrlResolver.isSafeToAutoRequest("https://app.example.com/styles/main.css"));
        assertFalse(UrlResolver.isSafeToAutoRequest("https://app.example.com/fonts/font.woff2"));
        assertFalse(UrlResolver.isSafeToAutoRequest("wss://ws.example.com/stream"));
    }

    @Test
    void sanitizesTemplatePlaceholdersWhenResolving() {
        assertEquals(
                "https://app.example.com/api/products/1/price",
                UrlResolver.resolve(BASE, "/api/products/${productId}/price")
        );
        assertEquals(
                "https://app.example.com/api/v1/users/1",
                UrlResolver.resolve(BASE, "/api/v1/users/{id}")
        );
        assertEquals(
                "https://app.example.com/api/products/1/price",
                UrlResolver.resolve(BASE, "//${url.host}/api/products/${encodeURIComponent(productId)}/price")
        );
        assertEquals(
                "https://app.example.com/api/v1/users/1",
                UrlResolver.resolve(BASE, "${location.origin}/api/v1/users/${id}")
        );
    }

    @Test
    void deduplicatesLinksAndEndpointsAcrossDifferentSourcePages() {
        Finding f1 = new Finding(
                FindingCategory.HTML_LINK,
                "/my-account",
                "https://app.example.com/my-account",
                "https://app.example.com/product?productId=1",
                "HTML href",
                "",
                ""
        );
        Finding f2 = new Finding(
                FindingCategory.HTML_LINK,
                "/my-account",
                "https://app.example.com/my-account",
                "https://app.example.com/product?productId=2",
                "HTML href",
                "",
                ""
        );
        assertEquals(f1.dedupeKey(), f2.dedupeKey());
    }

    @Test
    void extractsOriginCorrectly() {
        assertEquals("https://app.example.com", UrlResolver.originOf("https://APP.example.com/a/b?c=1"));
        assertEquals("http://localhost:8080", UrlResolver.originOf("http://localhost:8080/login"));
        assertEquals("", UrlResolver.originOf("/relative"));
    }
}
