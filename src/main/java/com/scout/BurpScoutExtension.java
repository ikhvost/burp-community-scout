package com.scout;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.MimeType;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;
import burp.api.montoya.proxy.http.InterceptedResponse;
import burp.api.montoya.proxy.http.ProxyResponseHandler;
import burp.api.montoya.proxy.http.ProxyResponseReceivedAction;
import burp.api.montoya.proxy.http.ProxyResponseToBeSentAction;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;

import javax.swing.JMenuItem;
import java.awt.Component;
import java.net.URI;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Queue;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Entry point for the Scout Burp Suite extension (Montoya API).
 */
public class BurpScoutExtension implements BurpExtension {

    private static final int MAX_CRAWL_PAGES = 200;
    private static final long REQUEST_DELAY_MS = 100L;

    private MontoyaApi api;
    private JsAnalyzer analyzer;
    private HtmlLinkExtractor htmlExtractor;
    private ScoutTab scoutTab;
    private Set<String> analyzedHashes;
    private ExecutorService passiveExecutor;
    private ExecutorService activeExecutor;

    private final AtomicBoolean stopRequested = new AtomicBoolean(false);
    private final AtomicBoolean activeRunning = new AtomicBoolean(false);

    private record ProbeTarget(String url, String authOriginUrl, String cookie, String auth) {
    }

    private record CrawlTarget(String url, int depth, String authOriginUrl, String cookie, String auth) {
    }

    @Override
    public void initialize(MontoyaApi api) {
        this.api = api;
        this.analyzer = new JsAnalyzer();
        this.htmlExtractor = new HtmlLinkExtractor();
        this.analyzedHashes = ConcurrentHashMap.newKeySet();

        this.passiveExecutor = Executors.newFixedThreadPool(2, runnable -> {
            Thread t = new Thread(runnable, "scout-passive");
            t.setDaemon(true);
            return t;
        });
        this.activeExecutor = Executors.newSingleThreadExecutor(runnable -> {
            Thread t = new Thread(runnable, "scout-active");
            t.setDaemon(true);
            return t;
        });

        api.extension().setName("Scout");

        this.scoutTab = new ScoutTab(
                this::scanProxyHistory,
                () -> analyzedHashes.clear(),
                this::sendToRepeater,
                this::probeEndpoints,
                this::startCrawl,
                this::stopActiveTasks
        );
        api.userInterface().applyThemeToComponent(scoutTab);
        api.userInterface().registerSuiteTab("Scout", scoutTab);

        api.proxy().registerResponseHandler(new ProxyResponseHandler() {
            @Override
            public ProxyResponseReceivedAction handleResponseReceived(InterceptedResponse interceptedResponse) {
                if (scoutTab.isPassiveEnabled()) {
                    HttpRequest request = interceptedResponse.initiatingRequest();
                    String url = request.url();
                    if (!scoutTab.isOnlyInScope() || api.scope().isInScope(url)) {
                        MimeType stated = interceptedResponse.statedMimeType();
                        MimeType inferred = interceptedResponse.inferredMimeType();
                        String contentType = interceptedResponse.hasHeader("Content-Type")
                                ? interceptedResponse.headerValue("Content-Type")
                                : "";
                        if (isInterestingPassiveAsset(url, stated, inferred, contentType)) {
                            String body = interceptedResponse.bodyToString();
                            String cookie = request.hasHeader("Cookie") ? request.headerValue("Cookie") : "";
                            String auth = request.hasHeader("Authorization") ? request.headerValue("Authorization") : "";
                            submitAnalysis(url, body, stated, inferred, contentType, cookie, auth, false, false);
                        }
                    }
                }
                return ProxyResponseReceivedAction.continueWith(interceptedResponse);
            }

            @Override
            public ProxyResponseToBeSentAction handleResponseToBeSent(InterceptedResponse interceptedResponse) {
                return ProxyResponseToBeSentAction.continueWith(interceptedResponse);
            }
        });

        api.userInterface().registerContextMenuItemsProvider(new ContextMenuItemsProvider() {
            @Override
            public List<Component> provideMenuItems(ContextMenuEvent event) {
                List<HttpRequestResponse> items = event.selectedRequestResponses();
                if (items.isEmpty() && event.messageEditorRequestResponse().isPresent()) {
                    items = List.of(event.messageEditorRequestResponse().get().requestResponse());
                }
                if (items.isEmpty()) {
                    return List.of();
                }

                List<HttpRequestResponse> snapshot = List.copyOf(items);
                JMenuItem scanItem = new JMenuItem("Scan with Scout (" + snapshot.size() + ")");
                scanItem.addActionListener(e -> scanSelectedItems(snapshot));

                JMenuItem crawlItem = new JMenuItem("Crawl with Scout (Spider, depth 2)");
                crawlItem.addActionListener(e -> crawlFromItems(snapshot, 2));

                return List.of(scanItem, crawlItem);
            }
        });

        api.extension().registerUnloadingHandler(() -> {
            stopRequested.set(true);
            passiveExecutor.shutdownNow();
            activeExecutor.shutdownNow();
            api.logging().logToOutput("Scout unloaded.");
        });

        api.logging().logToOutput("Scout loaded (Montoya API, Community Edition compatible).");
    }

    private void scanSelectedItems(List<HttpRequestResponse> items) {
        scoutTab.setStatusMessage("Scanning " + items.size() + " selected item(s)...");
        passiveExecutor.submit(() -> {
            int scanned = 0;
            for (HttpRequestResponse item : items) {
                if (!item.hasResponse()) {
                    continue;
                }
                HttpRequest req = item.request();
                HttpResponse resp = item.response();
                String url = req.url();
                MimeType stated = resp.statedMimeType();
                MimeType inferred = resp.inferredMimeType();
                String contentType = resp.hasHeader("Content-Type") ? resp.headerValue("Content-Type") : "";
                if (isBinaryOrIgnoredAsset(url, stated, inferred, contentType)) {
                    continue;
                }
                String cookie = req.hasHeader("Cookie") ? req.headerValue("Cookie") : "";
                String auth = req.hasHeader("Authorization") ? req.headerValue("Authorization") : "";
                analyzePayload(url, resp.bodyToString(), stated, inferred, contentType, cookie, auth, true, true);
                scanned++;
            }
            scoutTab.setStatusMessage("Manual scan finished (" + scanned + " item(s)).");
        });
    }

    private void scanProxyHistory() {
        passiveExecutor.submit(() -> {
            try {
                List<ProxyHttpRequestResponse> history = api.proxy().history();
                boolean onlyScope = scoutTab.isOnlyInScope();
                int processed = 0;

                for (ProxyHttpRequestResponse item : history) {
                    if (!item.hasResponse()) {
                        continue;
                    }
                    HttpRequest req = item.finalRequest();
                    String url = req.url();
                    if (onlyScope && !api.scope().isInScope(url)) {
                        continue;
                    }
                    HttpResponse resp = item.originalResponse();
                    MimeType stated = resp.statedMimeType();
                    MimeType inferred = resp.inferredMimeType();
                    String contentType = resp.hasHeader("Content-Type") ? resp.headerValue("Content-Type") : "";
                    if (!isInterestingPassiveAsset(url, stated, inferred, contentType)) {
                        continue;
                    }
                    String cookie = req.hasHeader("Cookie") ? req.headerValue("Cookie") : "";
                    String auth = req.hasHeader("Authorization") ? req.headerValue("Authorization") : "";
                    analyzePayload(url, resp.bodyToString(), stated, inferred, contentType, cookie, auth, false, false);
                    processed++;
                }
                scoutTab.setStatusMessage("Proxy history scan done (" + processed + " asset(s) checked).");
            } catch (Exception ex) {
                api.logging().logToError("Proxy history scan failed: " + ex.getMessage());
                scoutTab.setStatusMessage("Proxy history scan error (see Extensions -> Errors).");
            }
        });
    }

    private void probeEndpoints(List<Finding> candidates) {
        if (!activeRunning.compareAndSet(false, true)) {
            scoutTab.setStatusMessage("An active probe/crawl is already running (click Stop first).");
            return;
        }
        stopRequested.set(false);

        activeExecutor.submit(() -> {
            try {
                Map<String, ProbeTarget> targets = new LinkedHashMap<>();
                if (candidates != null) {
                    for (Finding f : candidates) {
                        String url = f.resolvedUrl();
                        if (UrlResolver.isSafeToAutoRequest(url) && api.scope().isInScope(url)) {
                            targets.putIfAbsent(url, new ProbeTarget(url, f.sourceUrl(), f.authCookie(), f.authHeader()));
                        }
                    }
                }

                if (targets.isEmpty()) {
                    scoutTab.setStatusMessage("No in-scope safe endpoints to probe (check Target -> Scope).");
                    return;
                }

                int total = targets.size();
                int done = 0;
                for (ProbeTarget target : targets.values()) {
                    if (stopRequested.get() || Thread.currentThread().isInterrupted()) {
                        scoutTab.setStatusMessage("Probe stopped (" + done + "/" + total + ").");
                        return;
                    }
                    done++;
                    scoutTab.setStatusMessage("Probing " + done + "/" + total + ": " + shortPath(target.url()));

                    HttpRequest req = buildGetRequest(target.url(), target.authOriginUrl(), target.cookie(), target.auth());
                    try {
                        HttpRequestResponse rr = api.http().sendRequest(req);
                        processLiveResponse(target.url(), rr, target.cookie(), target.auth());
                    } catch (Exception ex) {
                        scoutTab.updateProbeResult(target.url(), "ERR", "", ex.getMessage());
                        api.logging().logToError("Probe failed for " + target.url() + ": " + ex.getMessage());
                    }

                    if (!sleepRateLimit()) {
                        scoutTab.setStatusMessage("Probe stopped (" + done + "/" + total + ").");
                        return;
                    }
                }
                scoutTab.setStatusMessage("Probe finished (" + done + " endpoint(s)).");
            } finally {
                activeRunning.set(false);
            }
        });
    }

    private void startCrawl(List<Finding> seedFindings, int maxDepth) {
        if (!activeRunning.compareAndSet(false, true)) {
            scoutTab.setStatusMessage("An active probe/crawl is already running (click Stop first).");
            return;
        }
        stopRequested.set(false);

        activeExecutor.submit(() -> {
            try {
                List<CrawlTarget> seeds = new ArrayList<>();
                if (seedFindings != null) {
                    for (Finding f : seedFindings) {
                        if (UrlResolver.isSafeToAutoRequest(f.resolvedUrl()) && api.scope().isInScope(f.resolvedUrl())) {
                            seeds.add(new CrawlTarget(f.resolvedUrl(), 0, f.sourceUrl(), f.authCookie(), f.authHeader()));
                        } else if (UrlResolver.isSafeToAutoRequest(f.sourceUrl()) && api.scope().isInScope(f.sourceUrl())) {
                            seeds.add(new CrawlTarget(f.sourceUrl(), 0, f.sourceUrl(), f.authCookie(), f.authHeader()));
                        }
                    }
                }

                for (ProxyHttpRequestResponse item : api.proxy().history()) {
                    if (!item.hasResponse()) {
                        continue;
                    }
                    HttpRequest req = item.finalRequest();
                    String url = req.url();
                    if (UrlResolver.isSafeToAutoRequest(url) && api.scope().isInScope(url)) {
                        String cookie = req.hasHeader("Cookie") ? req.headerValue("Cookie") : "";
                        String auth = req.hasHeader("Authorization") ? req.headerValue("Authorization") : "";
                        seeds.add(new CrawlTarget(url, 0, url, cookie, auth));
                    }
                }

                runCrawlLoop(seeds, maxDepth);
            } finally {
                activeRunning.set(false);
            }
        });
    }

    private void crawlFromItems(List<HttpRequestResponse> seedItems, int maxDepth) {
        if (!activeRunning.compareAndSet(false, true)) {
            scoutTab.setStatusMessage("An active probe/crawl is already running (click Stop first).");
            return;
        }
        stopRequested.set(false);

        activeExecutor.submit(() -> {
            try {
                List<CrawlTarget> seeds = new ArrayList<>();
                for (HttpRequestResponse item : seedItems) {
                    HttpRequest req = item.request();
                    String url = req.url();
                    if (UrlResolver.isSafeToAutoRequest(url) && api.scope().isInScope(url)) {
                        String cookie = req.hasHeader("Cookie") ? req.headerValue("Cookie") : "";
                        String auth = req.hasHeader("Authorization") ? req.headerValue("Authorization") : "";
                        seeds.add(new CrawlTarget(url, 0, url, cookie, auth));
                    }
                }
                runCrawlLoop(seeds, maxDepth);
            } finally {
                activeRunning.set(false);
            }
        });
    }

    private void runCrawlLoop(List<CrawlTarget> rawSeeds, int maxDepth) {
        Queue<CrawlTarget> queue = new ArrayDeque<>();
        Set<String> queuedOrVisited = new HashSet<>();
        Set<String> seededOrigins = new LinkedHashSet<>();

        for (CrawlTarget seed : rawSeeds) {
            if (queuedOrVisited.add(seed.url())) {
                queue.add(seed);
            }
            String origin = UrlResolver.originOf(seed.url());
            if (!origin.isEmpty() && seededOrigins.add(origin)) {
                enqueueIfEligible(origin + "/robots.txt", 0, seed.authOriginUrl(), seed.cookie(), seed.auth(), queue, queuedOrVisited);
                enqueueIfEligible(origin + "/sitemap.xml", 0, seed.authOriginUrl(), seed.cookie(), seed.auth(), queue, queuedOrVisited);
            }
        }

        if (queue.isEmpty()) {
            scoutTab.setStatusMessage("No in-scope seed URLs found (add target to Target -> Scope).");
            return;
        }

        int fetched = 0;
        while (!queue.isEmpty() && fetched < MAX_CRAWL_PAGES) {
            if (stopRequested.get() || Thread.currentThread().isInterrupted()) {
                scoutTab.setStatusMessage("Crawl stopped (" + fetched + " page(s) fetched).");
                return;
            }
            CrawlTarget target = queue.poll();
            fetched++;
            scoutTab.setStatusMessage(
                    "Crawling [d=" + target.depth() + "/" + maxDepth + "]: "
                            + fetched + " fetched, " + queue.size() + " queued"
            );

            HttpRequest req = buildGetRequest(target.url(), target.authOriginUrl(), target.cookie(), target.auth());
            try {
                HttpRequestResponse rr = api.http().sendRequest(req);
                List<Finding> discovered = processLiveResponse(target.url(), rr, target.cookie(), target.auth());
                if (target.depth() < maxDepth) {
                    for (Finding f : discovered) {
                        if (f.category() == FindingCategory.ENDPOINT
                                || f.category() == FindingCategory.HTML_LINK
                                || f.category() == FindingCategory.SOURCEMAP) {
                            enqueueIfEligible(
                                    f.resolvedUrl(),
                                    target.depth() + 1,
                                    target.authOriginUrl(),
                                    target.cookie(),
                                    target.auth(),
                                    queue,
                                    queuedOrVisited
                            );
                        }
                    }
                }
            } catch (Exception ex) {
                scoutTab.updateProbeResult(target.url(), "ERR", "", ex.getMessage());
                api.logging().logToError("Crawl error for " + target.url() + ": " + ex.getMessage());
            }

            if (!sleepRateLimit()) {
                scoutTab.setStatusMessage("Crawl stopped (" + fetched + " page(s) fetched).");
                return;
            }
        }

        String capNote = fetched >= MAX_CRAWL_PAGES ? " (reached " + MAX_CRAWL_PAGES + " page cap)" : "";
        scoutTab.setStatusMessage("Crawl done: " + fetched + " page(s) fetched" + capNote + ".");
    }

    private void enqueueIfEligible(
            String url,
            int depth,
            String authOriginUrl,
            String cookie,
            String auth,
            Queue<CrawlTarget> queue,
            Set<String> queuedOrVisited
    ) {
        if (!UrlResolver.isSafeToAutoRequest(url) || !api.scope().isInScope(url)) {
            return;
        }
        if (queuedOrVisited.add(url)) {
            queue.add(new CrawlTarget(url, depth, authOriginUrl, cookie, auth));
        }
    }

    private List<Finding> processLiveResponse(
            String url,
            HttpRequestResponse rr,
            String cookie,
            String auth
    ) {
        if (rr == null || !rr.hasResponse()) {
            scoutTab.updateProbeResult(url, "NO_RESP", "", "");
            return List.of();
        }

        if (scoutTab.isAddToSiteMap()) {
            api.siteMap().add(rr);
        }

        HttpResponse resp = rr.response();
        short status = resp.statusCode();
        int len = resp.body().length();
        MimeType stated = resp.statedMimeType();
        MimeType inferred = resp.inferredMimeType();
        String contentType = resp.hasHeader("Content-Type") ? resp.headerValue("Content-Type") : "";

        if (status >= 300 && status < 400 && resp.hasHeader("Location")) {
            String location = resp.headerValue("Location").trim();
            scoutTab.updateProbeResult(url, String.valueOf(status), String.valueOf(len), "-> " + location);
            String resolvedLoc = UrlResolver.resolve(url, location);
            if (!resolvedLoc.isEmpty()) {
                Finding redirectFinding = new Finding(
                        FindingCategory.ENDPOINT,
                        location,
                        resolvedLoc,
                        url,
                        "Redirect " + status + " -> " + location,
                        cookie,
                        auth
                );
                List<Finding> list = List.of(redirectFinding);
                scoutTab.addFindings(list);
                return list;
            }
            return List.of();
        }

        if (isBinaryOrIgnoredAsset(url, stated, inferred, contentType)) {
            scoutTab.updateProbeResult(url, String.valueOf(status), String.valueOf(len), shortContentType(contentType, inferred));
            return List.of();
        }

        String body = resp.bodyToString();
        boolean isHtml = isHtmlAsset(stated, inferred, contentType);
        String title = isHtml ? HtmlLinkExtractor.extractPageTitle(body) : "";
        String shortCt = shortContentType(contentType, inferred);
        String info = title.isEmpty() ? shortCt : (shortCt.isEmpty() ? title : shortCt + " | " + title);

        scoutTab.updateProbeResult(url, String.valueOf(status), String.valueOf(len), info);
        return analyzePayload(url, body, stated, inferred, contentType, cookie, auth, false, false);
    }

    private void stopActiveTasks() {
        stopRequested.set(true);
    }

    private void submitAnalysis(
            String url,
            String body,
            MimeType stated,
            MimeType inferred,
            String contentType,
            String cookie,
            String auth,
            boolean force,
            boolean treatGenericAsJs
    ) {
        passiveExecutor.submit(() -> {
            try {
                analyzePayload(url, body, stated, inferred, contentType, cookie, auth, force, treatGenericAsJs);
            } catch (Exception ex) {
                api.logging().logToError("Analysis error for " + url + ": " + ex.getMessage());
            }
        });
    }

    private List<Finding> analyzePayload(
            String url,
            String body,
            MimeType stated,
            MimeType inferred,
            String contentType,
            String cookie,
            String auth,
            boolean force,
            boolean treatGenericAsJs
    ) {
        if (body == null || body.isBlank() || isBinaryOrIgnoredAsset(url, stated, inferred, contentType)) {
            return List.of();
        }

        boolean isJs = isScriptAsset(url, stated, inferred, contentType);
        boolean isHtml = isHtmlAsset(stated, inferred, contentType);
        boolean isRobots = isRobotsUrl(url);
        boolean isSitemap = isSitemapUrl(url, contentType);

        if (treatGenericAsJs && !isJs && !isHtml && !isRobots && !isSitemap) {
            isJs = true;
        }
        if (!isJs && !isHtml && !isRobots && !isSitemap) {
            return List.of();
        }

        String hashInput = (isJs && !isHtml && !isRobots && !isSitemap) ? body : (url + "|" + body);
        String hash = JsAnalyzer.sha256Hex(hashInput);
        if (!force && !analyzedHashes.add(hash)) {
            return List.of();
        }

        List<Finding> collected = new ArrayList<>();
        if (isJs) {
            collected.addAll(analyzer.analyze(url, body, cookie, auth));
        }
        if (isHtml) {
            if (scoutTab.isScanInlineScripts()) {
                for (String inlineScript : JsAnalyzer.extractInlineScripts(body)) {
                    collected.addAll(analyzer.analyze(url, inlineScript, cookie, auth));
                }
            }
            if (scoutTab.isExtractHtmlLinks()) {
                collected.addAll(htmlExtractor.extractHtmlLinks(url, body, cookie, auth));
            }
        }
        if (isRobots) {
            collected.addAll(htmlExtractor.extractRobotsPaths(url, body, cookie, auth));
        }
        if (isSitemap) {
            collected.addAll(htmlExtractor.extractSitemapUrls(url, body, cookie, auth));
        }

        scoutTab.incrementAnalyzedCount();
        if (!collected.isEmpty()) {
            scoutTab.addFindings(collected);
        }
        return collected;
    }

    private void sendToRepeater(Finding finding) {
        if (!UrlResolver.isHttpUrl(finding.resolvedUrl())) {
            scoutTab.setStatusMessage("Selected finding does not have an HTTP/HTTPS URL.");
            return;
        }
        try {
            HttpRequest req = buildGetRequest(
                    finding.resolvedUrl(),
                    finding.sourceUrl(),
                    finding.authCookie(),
                    finding.authHeader()
            );
            String caption = "Scout: " + shortPath(finding.resolvedUrl());
            api.repeater().sendToRepeater(req, caption);
            scoutTab.setStatusMessage("Sent to Repeater: " + shortPath(finding.resolvedUrl()));
        } catch (Exception ex) {
            api.logging().logToError("Failed to send to Repeater (" + finding.resolvedUrl() + "): " + ex.getMessage());
            scoutTab.setStatusMessage("Failed to send to Repeater.");
        }
    }

    private static HttpRequest buildGetRequest(
            String targetUrl,
            String authOriginUrl,
            String cookie,
            String auth
    ) {
        HttpRequest req = HttpRequest.httpRequestFromUrl(targetUrl);
        if (UrlResolver.isSameHost(authOriginUrl, targetUrl)) {
            if (cookie != null && !cookie.isBlank()) {
                req = req.withAddedHeader("Cookie", cookie);
            }
            if (auth != null && !auth.isBlank()) {
                req = req.withAddedHeader("Authorization", auth);
            }
        }
        return req;
    }

    private static boolean sleepRateLimit() {
        try {
            Thread.sleep(REQUEST_DELAY_MS);
            return true;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        }
    }

    private boolean isInterestingPassiveAsset(
            String url,
            MimeType stated,
            MimeType inferred,
            String contentType
    ) {
        if (isScriptAsset(url, stated, inferred, contentType)) {
            return true;
        }
        if ((scoutTab.isScanInlineScripts() || scoutTab.isExtractHtmlLinks())
                && isHtmlAsset(stated, inferred, contentType)) {
            return true;
        }
        return isRobotsUrl(url) || isSitemapUrl(url, contentType);
    }

    private static boolean isBinaryOrIgnoredAsset(
            String url,
            MimeType stated,
            MimeType inferred,
            String contentType
    ) {
        if (UrlResolver.isStaticOrBinaryPath(url)) {
            return true;
        }
        String ct = contentType == null ? "" : contentType.toLowerCase(Locale.ROOT);
        if (ct.contains("image/")
                || ct.contains("audio/")
                || ct.contains("video/")
                || ct.contains("font/")
                || ct.contains("text/css")
                || ct.contains("application/octet-stream")
                || ct.contains("application/pdf")
                || ct.contains("application/zip")) {
            return true;
        }
        return isBinaryMimeType(stated) || isBinaryMimeType(inferred);
    }

    private static boolean isBinaryMimeType(MimeType mime) {
        if (mime == null) {
            return false;
        }
        String name = mime.name();
        return name.startsWith("IMAGE")
                || name.contains("BINARY")
                || name.contains("FONT")
                || name.contains("SOUND")
                || name.contains("VIDEO")
                || "CSS".equals(name);
    }

    private static boolean isScriptAsset(
            String url,
            MimeType stated,
            MimeType inferred,
            String contentType
    ) {
        if (stated == MimeType.SCRIPT || inferred == MimeType.SCRIPT) {
            return true;
        }
        String ct = contentType == null ? "" : contentType.toLowerCase(Locale.ROOT);
        if (ct.contains("javascript") || ct.contains("ecmascript")) {
            return true;
        }
        String path = urlPathLower(url);
        return path.endsWith(".js") || path.endsWith(".mjs") || path.endsWith(".jsx") || path.endsWith(".ts");
    }

    private static boolean isHtmlAsset(MimeType stated, MimeType inferred, String contentType) {
        if (stated == MimeType.HTML || inferred == MimeType.HTML) {
            return true;
        }
        String ct = contentType == null ? "" : contentType.toLowerCase(Locale.ROOT);
        return ct.contains("text/html") || ct.contains("application/xhtml");
    }

    private static boolean isRobotsUrl(String url) {
        return urlPathLower(url).endsWith("/robots.txt");
    }

    private static boolean isSitemapUrl(String url, String contentType) {
        String path = urlPathLower(url);
        if (path.endsWith("/sitemap.xml") || path.endsWith("sitemap_index.xml")) {
            return true;
        }
        String ct = contentType == null ? "" : contentType.toLowerCase(Locale.ROOT);
        return path.endsWith(".xml") && path.contains("sitemap") && ct.contains("xml");
    }

    private static String urlPathLower(String url) {
        if (url == null) {
            return "";
        }
        String lower = url.toLowerCase(Locale.ROOT);
        int q = lower.indexOf('?');
        return q >= 0 ? lower.substring(0, q) : lower;
    }

    private static String shortContentType(String contentType, MimeType inferred) {
        if (contentType != null && !contentType.isBlank()) {
            int semi = contentType.indexOf(';');
            return (semi >= 0 ? contentType.substring(0, semi) : contentType).trim();
        }
        return inferred != null ? inferred.name().toLowerCase(Locale.ROOT) : "";
    }

    private static String shortPath(String url) {
        try {
            URI uri = URI.create(url);
            String path = uri.getRawPath();
            if (path == null || path.isBlank()) {
                return uri.getHost() != null ? uri.getHost() : url;
            }
            return path.length() > 35 ? "..." + path.substring(path.length() - 32) : path;
        } catch (IllegalArgumentException e) {
            return url.length() > 35 ? url.substring(0, 35) : url;
        }
    }
}
