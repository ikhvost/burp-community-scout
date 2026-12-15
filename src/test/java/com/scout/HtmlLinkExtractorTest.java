package com.scout;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class HtmlLinkExtractorTest {

    private static final String SOURCE = "https://target.tld/app/index.html";
    private final HtmlLinkExtractor extractor = new HtmlLinkExtractor();

    @Test
    void extractsHtmlLinksFormsAndEmbeddedScriptsWhileFilteringNoise() {
        String html = """
                <html>
                  <head>
                    <link rel="stylesheet" href="/static/styles.css">
                    <script src="/static/app.bundle.js"></script>
                  </head>
                  <body>
                    <a href="/dashboard">Dashboard</a>
                    <a href="#section1">Anchor</a>
                    <a href="javascript:void(0)">Void</a>
                    <a href="mailto:test@target.tld">Mail</a>
                    <a href="/img/banner.png">Banner</a>
                    <form method="post" action="/api/login">
                      <input name="user">
                    </form>
                    <iframe src="/embed/panel"></iframe>
                  </body>
                </html>
                """;

        List<Finding> findings = extractor.extractHtmlLinks(SOURCE, html, "", "");
        List<String> values = findings.stream().map(Finding::value).toList();
        List<String> resolved = findings.stream().map(Finding::resolvedUrl).toList();

        assertTrue(values.contains("/dashboard"));
        assertTrue(values.contains("Form [POST] /api/login"));
        assertTrue(values.contains("/static/app.bundle.js"));
        assertTrue(values.contains("/embed/panel"));

        assertTrue(resolved.contains("https://target.tld/dashboard"));
        assertTrue(resolved.contains("https://target.tld/api/login"));
        assertTrue(resolved.contains("https://target.tld/static/app.bundle.js"));
        assertTrue(resolved.contains("https://target.tld/embed/panel"));

        assertFalse(values.contains("/static/styles.css"));
        assertFalse(values.contains("/img/banner.png"));
        assertFalse(values.contains("#section1"));
        assertFalse(values.contains("javascript:void(0)"));
        assertFalse(values.contains("mailto:test@target.tld"));
    }

    @Test
    void extractsRobotsDirectivesAndIgnoresRootOnly() {
        String robots = """
                User-agent: *
                Disallow: /
                Disallow: /admin/* # internal panel
                Allow: /api/docs$
                Sitemap: https://target.tld/sitemap.xml
                """;

        List<Finding> findings = extractor.extractRobotsPaths("https://target.tld/robots.txt", robots, "", "");
        List<String> resolved = findings.stream().map(Finding::resolvedUrl).toList();

        assertEquals(3, findings.size());
        assertTrue(resolved.contains("https://target.tld/admin/"));
        assertTrue(resolved.contains("https://target.tld/api/docs"));
        assertTrue(resolved.contains("https://target.tld/sitemap.xml"));
    }

    @Test
    void extractsSitemapLocations() {
        String xml = """
                <?xml version="1.0" encoding="UTF-8"?>
                <urlset>
                  <url><loc>https://target.tld/hidden-portal</loc></url>
                  <url><loc>/relative-item</loc></url>
                </urlset>
                """;

        List<Finding> findings = extractor.extractSitemapUrls("https://target.tld/sitemap.xml", xml, "", "");
        List<String> resolved = findings.stream().map(Finding::resolvedUrl).toList();

        assertEquals(2, findings.size());
        assertTrue(resolved.contains("https://target.tld/hidden-portal"));
        assertTrue(resolved.contains("https://target.tld/relative-item"));
    }

    @Test
    void extractsAndNormalizesPageTitle() {
        assertEquals(
                "Admin Portal",
                HtmlLinkExtractor.extractPageTitle("<html><head><title>\n  Admin   Portal \n</title></head></html>")
        );
        assertEquals("", HtmlLinkExtractor.extractPageTitle("<html><body>No title</body></html>"));
    }
}
