package com.scout;

/**
 * Categories of findings extracted from JavaScript and inline script responses.
 */
public enum FindingCategory {
    ENDPOINT("Endpoint"),
    HTML_LINK("HTML / Form"),
    SOURCEMAP("Source Map"),
    DOM_SINK("DOM Sink"),
    SECRET("Secret / Note"),
    PARAM("Sus Param");

    private final String label;

    FindingCategory(String label) {
        this.label = label;
    }

    public String label() {
        return label;
    }

    @Override
    public String toString() {
        return label;
    }
}
