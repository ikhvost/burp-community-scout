package com.jsscout;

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
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Entry point for the Community JS Scout Burp Suite extension (Montoya API).
 */
public class BurpJsScoutExtension implements BurpExtension {

    private MontoyaApi api;
    private JsAnalyzer analyzer;
    private ScoutTab scoutTab;
    private Set<String> analyzedHashes;
    private ExecutorService executor;

    @Override
    public void initialize(MontoyaApi api) {
        this.api = api;
        this.analyzer = new JsAnalyzer();
        this.analyzedHashes = ConcurrentHashMap.newKeySet();
        this.executor = Executors.newFixedThreadPool(2, runnable -> {
            Thread t = new Thread(runnable, "community-js-scout-worker");
            t.setDaemon(true);
            return t;
        });

        api.extension().setName("Community JS Scout");

        this.scoutTab = new ScoutTab(
                this::scanProxyHistory,
                () -> analyzedHashes.clear(),
                this::sendToRepeater
        );
        api.userInterface().applyThemeToComponent(scoutTab);
        api.userInterface().registerSuiteTab("JS Scout", scoutTab);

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
                        boolean isJs = isScriptAsset(url, stated, inferred, contentType);
                        boolean isHtml = scoutTab.isScanInlineScripts()
                                && isHtmlAsset(stated, inferred, contentType);
                        if (isJs || isHtml) {
                            String body = interceptedResponse.bodyToString();
                            String cookie = request.hasHeader("Cookie") ? request.headerValue("Cookie") : "";
                            String auth = request.hasHeader("Authorization") ? request.headerValue("Authorization") : "";
                            submitAnalysis(url, body, isJs, isHtml, cookie, auth, false);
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
                JMenuItem menuItem = new JMenuItem("Scan with JS Scout (" + snapshot.size() + ")");
                menuItem.addActionListener(e -> scanSelectedItems(snapshot));
                return List.of(menuItem);
            }
        });

        api.extension().registerUnloadingHandler(() -> {
            executor.shutdownNow();
            api.logging().logToOutput("Community JS Scout unloaded.");
        });

        api.logging().logToOutput("Community JS Scout loaded (Montoya API, Community Edition compatible).");
    }

    private void scanSelectedItems(List<HttpRequestResponse> items) {
        scoutTab.setStatusMessage("Scanning " + items.size() + " selected item(s)...");
        executor.submit(() -> {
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
                boolean isJs = isScriptAsset(url, stated, inferred, contentType);
                boolean isHtml = isHtmlAsset(stated, inferred, contentType);

                // Context-menu scan always analyzes even if MIME looks generic (e.g. text/plain)
                boolean analyzeAsJs = isJs || !isHtml;
                String cookie = req.hasHeader("Cookie") ? req.headerValue("Cookie") : "";
                String auth = req.hasHeader("Authorization") ? req.headerValue("Authorization") : "";
                analyzePayload(url, resp.bodyToString(), analyzeAsJs, isHtml, cookie, auth, true);
                scanned++;
            }
            scoutTab.setStatusMessage("Manual scan finished (" + scanned + " item(s)).");
        });
    }

    private void scanProxyHistory() {
        executor.submit(() -> {
            try {
                List<ProxyHttpRequestResponse> history = api.proxy().history();
                boolean onlyScope = scoutTab.isOnlyInScope();
                boolean includeInline = scoutTab.isScanInlineScripts();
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
                    boolean isJs = isScriptAsset(url, stated, inferred, contentType);
                    boolean isHtml = includeInline && isHtmlAsset(stated, inferred, contentType);
                    if (!isJs && !isHtml) {
                        continue;
                    }
                    String cookie = req.hasHeader("Cookie") ? req.headerValue("Cookie") : "";
                    String auth = req.hasHeader("Authorization") ? req.headerValue("Authorization") : "";
                    analyzePayload(url, resp.bodyToString(), isJs, isHtml, cookie, auth, false);
                    processed++;
                }
                scoutTab.setStatusMessage("Proxy history scan done (" + processed + " asset(s) checked).");
            } catch (Exception ex) {
                api.logging().logToError("Proxy history scan failed: " + ex.getMessage());
                scoutTab.setStatusMessage("Proxy history scan error (see Extensions -> Errors).");
            }
        });
    }

    private void submitAnalysis(
            String url,
            String body,
            boolean isJs,
            boolean isHtml,
            String cookie,
            String auth,
            boolean force
    ) {
        executor.submit(() -> {
            try {
                analyzePayload(url, body, isJs, isHtml, cookie, auth, force);
            } catch (Exception ex) {
                api.logging().logToError("Analysis error for " + url + ": " + ex.getMessage());
            }
        });
    }

    private void analyzePayload(
            String url,
            String body,
            boolean isJs,
            boolean isHtml,
            String cookie,
            String auth,
            boolean force
    ) {
        if (body == null || body.isBlank()) {
            return;
        }
        String hash = JsAnalyzer.sha256Hex(body);
        if (!force && !analyzedHashes.add(hash)) {
            return;
        }

        List<Finding> collected = new ArrayList<>();
        if (isJs) {
            collected.addAll(analyzer.analyze(url, body, cookie, auth));
        }
        if (isHtml) {
            for (String inlineScript : JsAnalyzer.extractInlineScripts(body)) {
                collected.addAll(analyzer.analyze(url, inlineScript, cookie, auth));
            }
        }

        scoutTab.incrementAnalyzedCount();
        if (!collected.isEmpty()) {
            scoutTab.addFindings(collected);
        }
    }

    private void sendToRepeater(Finding finding) {
        if (!UrlResolver.isHttpUrl(finding.resolvedUrl())) {
            scoutTab.setStatusMessage("Selected finding does not have an HTTP/HTTPS URL.");
            return;
        }
        try {
            HttpRequest req = HttpRequest.httpRequestFromUrl(finding.resolvedUrl());
            if (UrlResolver.isSameHost(finding.sourceUrl(), finding.resolvedUrl())) {
                if (!finding.authCookie().isBlank()) {
                    req = req.withAddedHeader("Cookie", finding.authCookie());
                }
                if (!finding.authHeader().isBlank()) {
                    req = req.withAddedHeader("Authorization", finding.authHeader());
                }
            }
            String caption = "JS Scout: " + shortPath(finding.resolvedUrl());
            api.repeater().sendToRepeater(req, caption);
            scoutTab.setStatusMessage("Sent to Repeater: " + shortPath(finding.resolvedUrl()));
        } catch (Exception ex) {
            api.logging().logToError("Failed to send to Repeater (" + finding.resolvedUrl() + "): " + ex.getMessage());
            scoutTab.setStatusMessage("Failed to send to Repeater.");
        }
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
        if (url != null) {
            String lowerUrl = url.toLowerCase(Locale.ROOT);
            int q = lowerUrl.indexOf('?');
            String path = q >= 0 ? lowerUrl.substring(0, q) : lowerUrl;
            return path.endsWith(".js") || path.endsWith(".mjs") || path.endsWith(".jsx") || path.endsWith(".ts");
        }
        return false;
    }

    private static boolean isHtmlAsset(MimeType stated, MimeType inferred, String contentType) {
        if (stated == MimeType.HTML || inferred == MimeType.HTML) {
            return true;
        }
        String ct = contentType == null ? "" : contentType.toLowerCase(Locale.ROOT);
        return ct.contains("text/html") || ct.contains("application/xhtml");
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
