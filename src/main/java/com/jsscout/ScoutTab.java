package com.jsscout;

import javax.swing.BorderFactory;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JMenuItem;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPopupMenu;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.ListSelectionModel;
import javax.swing.RowFilter;
import javax.swing.SwingUtilities;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.table.TableRowSorter;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;

/**
 * Main Burp Suite tab for Community JS Scout.
 */
public class ScoutTab extends JPanel {

    private final FindingsTableModel tableModel = new FindingsTableModel();
    private final TableRowSorter<FindingsTableModel> rowSorter = new TableRowSorter<>(tableModel);
    private final JTable table = new JTable(tableModel);

    private final JCheckBox passiveEnabledBox = new JCheckBox("Passive Auto-Scan", true);
    private final JCheckBox onlyInScopeBox = new JCheckBox("Only in Scope", true);
    private final JCheckBox scanInlineScriptsBox = new JCheckBox("Scan Inline HTML <script>", true);

    private final JComboBox<String> categoryFilter = new JComboBox<>();
    private final JTextField searchField = new JTextField(24);
    private final JLabel statsLabel = new JLabel("Showing 0 / 0 | Analyzed files: 0");
    private final JTextArea detailArea = new JTextArea(6, 80);

    private final AtomicInteger analyzedCount = new AtomicInteger(0);
    private volatile String statusSuffix = "";

    private final Consumer<Finding> onSendToRepeater;

    public ScoutTab(
            Runnable onScanProxyHistory,
            Runnable onClearCache,
            Consumer<Finding> onSendToRepeater
    ) {
        super(new BorderLayout(8, 8));
        this.onSendToRepeater = onSendToRepeater;

        setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));
        add(buildTopToolbar(onScanProxyHistory, onClearCache), BorderLayout.NORTH);
        add(buildCenterSplitPane(), BorderLayout.CENTER);

        configureTable();
        updateStats();
    }

    private JPanel buildTopToolbar(Runnable onScanProxyHistory, Runnable onClearCache) {
        JPanel container = new JPanel();
        container.setLayout(new BoxLayout(container, BoxLayout.Y_AXIS));

        JPanel row1 = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 4));
        JButton scanHistoryBtn = new JButton("Scan Proxy History");
        JButton clearBtn = new JButton("Clear");

        scanHistoryBtn.addActionListener(e -> {
            setStatusMessage("Scanning Proxy history...");
            onScanProxyHistory.run();
        });
        clearBtn.addActionListener(e -> {
            tableModel.clear();
            analyzedCount.set(0);
            statusSuffix = "";
            detailArea.setText("");
            onClearCache.run();
            updateStats();
        });

        row1.add(passiveEnabledBox);
        row1.add(onlyInScopeBox);
        row1.add(scanInlineScriptsBox);
        row1.add(scanHistoryBtn);
        row1.add(clearBtn);

        JPanel row2 = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 4));
        categoryFilter.addItem("ALL");
        for (FindingCategory category : FindingCategory.values()) {
            categoryFilter.addItem(category.label());
        }
        categoryFilter.addActionListener(e -> applyFilters());

        searchField.getDocument().addDocumentListener(new DocumentListener() {
            @Override
            public void insertUpdate(DocumentEvent e) {
                applyFilters();
            }

            @Override
            public void removeUpdate(DocumentEvent e) {
                applyFilters();
            }

            @Override
            public void changedUpdate(DocumentEvent e) {
                applyFilters();
            }
        });

        row2.add(new JLabel("Category:"));
        row2.add(categoryFilter);
        row2.add(new JLabel("Search:"));
        row2.add(searchField);
        row2.add(statsLabel);

        container.add(row1);
        container.add(row2);
        return container;
    }

    private JSplitPane buildCenterSplitPane() {
        JScrollPane tableScroll = new JScrollPane(table);

        JPanel detailPanel = new JPanel(new BorderLayout(6, 6));
        detailArea.setEditable(false);
        detailArea.setLineWrap(true);
        detailArea.setWrapStyleWord(true);
        detailArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        detailPanel.add(new JScrollPane(detailArea), BorderLayout.CENTER);

        JPanel actionBar = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 4));
        JButton sendRepeaterBtn = new JButton("Send Selected to Repeater");
        JButton copyFilteredBtn = new JButton("Copy Filtered");
        JButton exportCsvBtn = new JButton("Export CSV");
        JButton exportEndpointsBtn = new JButton("Export Endpoints TXT");

        sendRepeaterBtn.addActionListener(e -> sendSelectedFindingToRepeater());
        copyFilteredBtn.addActionListener(e -> copyAllFilteredFindings());
        exportCsvBtn.addActionListener(e -> exportCsv());
        exportEndpointsBtn.addActionListener(e -> exportEndpointsTxt());

        actionBar.add(sendRepeaterBtn);
        actionBar.add(copyFilteredBtn);
        actionBar.add(exportCsvBtn);
        actionBar.add(exportEndpointsBtn);
        detailPanel.add(actionBar, BorderLayout.SOUTH);

        JSplitPane splitPane = new JSplitPane(JSplitPane.VERTICAL_SPLIT, tableScroll, detailPanel);
        splitPane.setResizeWeight(0.72);
        return splitPane;
    }

    private void configureTable() {
        table.setRowSorter(rowSorter);
        table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        table.setAutoResizeMode(JTable.AUTO_RESIZE_LAST_COLUMN);
        table.setFillsViewportHeight(true);

        table.getColumnModel().getColumn(0).setPreferredWidth(50);
        table.getColumnModel().getColumn(0).setMaxWidth(75);
        table.getColumnModel().getColumn(1).setPreferredWidth(115);
        table.getColumnModel().getColumn(1).setMaxWidth(150);
        table.getColumnModel().getColumn(2).setPreferredWidth(260);
        table.getColumnModel().getColumn(3).setPreferredWidth(280);
        table.getColumnModel().getColumn(4).setPreferredWidth(260);
        table.getColumnModel().getColumn(5).setPreferredWidth(300);

        table.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) {
                updateDetailsForSelection();
            }
        });

        JPopupMenu popupMenu = buildContextMenu();
        table.addMouseListener(new MouseAdapter() {
            @Override
            public void mouseClicked(MouseEvent e) {
                if (e.getClickCount() == 2 && SwingUtilities.isLeftMouseButton(e)) {
                    sendSelectedFindingToRepeater();
                }
            }

            @Override
            public void mousePressed(MouseEvent e) {
                maybeShowPopup(e);
            }

            @Override
            public void mouseReleased(MouseEvent e) {
                maybeShowPopup(e);
            }

            private void maybeShowPopup(MouseEvent e) {
                if (e.isPopupTrigger()) {
                    int row = table.rowAtPoint(e.getPoint());
                    if (row >= 0) {
                        table.setRowSelectionInterval(row, row);
                    }
                    popupMenu.show(e.getComponent(), e.getX(), e.getY());
                }
            }
        });
    }

    private JPopupMenu buildContextMenu() {
        JPopupMenu menu = new JPopupMenu();

        JMenuItem sendRepeater = new JMenuItem("Send to Repeater");
        sendRepeater.addActionListener(e -> sendSelectedFindingToRepeater());

        JMenuItem copyFinding = new JMenuItem("Copy Finding");
        copyFinding.addActionListener(e -> {
            Finding f = getSelectedFinding();
            if (f != null) {
                copyToClipboard(f.value());
            }
        });

        JMenuItem copyResolvedUrl = new JMenuItem("Copy Resolved URL");
        copyResolvedUrl.addActionListener(e -> {
            Finding f = getSelectedFinding();
            if (f != null) {
                copyToClipboard(f.resolvedUrl().isBlank() ? f.sourceUrl() : f.resolvedUrl());
            }
        });

        JMenuItem copyAllFiltered = new JMenuItem("Copy All Filtered Findings");
        copyAllFiltered.addActionListener(e -> copyAllFilteredFindings());

        menu.add(sendRepeater);
        menu.addSeparator();
        menu.add(copyFinding);
        menu.add(copyResolvedUrl);
        menu.add(copyAllFiltered);
        return menu;
    }

    private void applyFilters() {
        String selectedCategory = (String) categoryFilter.getSelectedItem();
        String query = searchField.getText().trim().toLowerCase(Locale.ROOT);

        List<RowFilter<FindingsTableModel, Integer>> filters = new ArrayList<>();
        if (selectedCategory != null && !"ALL".equals(selectedCategory)) {
            filters.add(new RowFilter<>() {
                @Override
                public boolean include(Entry<? extends FindingsTableModel, ? extends Integer> entry) {
                    return selectedCategory.equals(entry.getStringValue(1));
                }
            });
        }
        if (!query.isEmpty()) {
            filters.add(new RowFilter<>() {
                @Override
                public boolean include(Entry<? extends FindingsTableModel, ? extends Integer> entry) {
                    for (int i = 1; i < entry.getValueCount(); i++) {
                        String val = entry.getStringValue(i);
                        if (val != null && val.toLowerCase(Locale.ROOT).contains(query)) {
                            return true;
                        }
                    }
                    return false;
                }
            });
        }

        if (filters.isEmpty()) {
            rowSorter.setRowFilter(null);
        } else if (filters.size() == 1) {
            rowSorter.setRowFilter(filters.get(0));
        } else {
            rowSorter.setRowFilter(RowFilter.andFilter(filters));
        }
        updateStats();
    }

    private void updateDetailsForSelection() {
        Finding f = getSelectedFinding();
        if (f == null) {
            detailArea.setText("");
            return;
        }
        StringBuilder sb = new StringBuilder();
        sb.append("Category:     ").append(f.category().label()).append('\n');
        sb.append("Finding:      ").append(f.value()).append('\n');
        sb.append("Resolved URL: ").append(f.resolvedUrl()).append('\n');
        sb.append("Source URL:   ").append(f.sourceUrl()).append('\n');
        sb.append("Context:      ").append(f.context());
        detailArea.setText(sb.toString());
        detailArea.setCaretPosition(0);
    }

    private Finding getSelectedFinding() {
        int viewRow = table.getSelectedRow();
        if (viewRow < 0) {
            return null;
        }
        int modelRow = table.convertRowIndexToModel(viewRow);
        return tableModel.getFindingAt(modelRow);
    }

    private List<Finding> getFilteredFindings() {
        int count = table.getRowCount();
        List<Finding> list = new ArrayList<>(count);
        for (int viewRow = 0; viewRow < count; viewRow++) {
            int modelRow = table.convertRowIndexToModel(viewRow);
            list.add(tableModel.getFindingAt(modelRow));
        }
        return list;
    }

    private void sendSelectedFindingToRepeater() {
        Finding f = getSelectedFinding();
        if (f == null) {
            setStatusMessage("Select a row first.");
            return;
        }
        if (!f.hasHttpResolvedUrl()) {
            setStatusMessage("Selected finding has no HTTP/HTTPS Resolved URL.");
            return;
        }
        onSendToRepeater.accept(f);
    }

    private void copyAllFilteredFindings() {
        List<Finding> filtered = getFilteredFindings();
        if (filtered.isEmpty()) {
            setStatusMessage("Nothing to copy.");
            return;
        }
        StringBuilder sb = new StringBuilder();
        for (Finding f : filtered) {
            sb.append('[').append(f.category().label()).append("] ").append(f.value());
            if (!f.resolvedUrl().isBlank()) {
                sb.append(" -> ").append(f.resolvedUrl());
            }
            sb.append(" (from ").append(f.sourceUrl()).append(")\n");
        }
        copyToClipboard(sb.toString());
        setStatusMessage("Copied " + filtered.size() + " findings.");
    }

    private void exportCsv() {
        List<Finding> filtered = getFilteredFindings();
        if (filtered.isEmpty()) {
            setStatusMessage("Nothing to export.");
            return;
        }
        JFileChooser chooser = new JFileChooser();
        chooser.setSelectedFile(new File("js-scout-findings.csv"));
        if (chooser.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) {
            return;
        }
        StringBuilder csv = new StringBuilder("Category,Finding,Resolved URL,Source URL,Context\n");
        for (Finding f : filtered) {
            csv.append(escapeCsv(f.category().label())).append(',')
                    .append(escapeCsv(f.value())).append(',')
                    .append(escapeCsv(f.resolvedUrl())).append(',')
                    .append(escapeCsv(f.sourceUrl())).append(',')
                    .append(escapeCsv(f.context())).append('\n');
        }
        writeExportFile(chooser.getSelectedFile(), csv.toString());
    }

    private void exportEndpointsTxt() {
        Set<String> lines = new LinkedHashSet<>();
        for (Finding f : getFilteredFindings()) {
            if (f.category() == FindingCategory.ENDPOINT || f.category() == FindingCategory.SOURCEMAP) {
                lines.add(f.resolvedUrl().isBlank() ? f.value() : f.resolvedUrl());
            }
        }
        if (lines.isEmpty()) {
            setStatusMessage("No endpoints/source maps in current filter.");
            return;
        }
        JFileChooser chooser = new JFileChooser();
        chooser.setSelectedFile(new File("js-scout-endpoints.txt"));
        if (chooser.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) {
            return;
        }
        writeExportFile(chooser.getSelectedFile(), String.join("\n", lines) + "\n");
    }

    private void writeExportFile(File file, String content) {
        try {
            Files.writeString(file.toPath(), content, StandardCharsets.UTF_8);
            setStatusMessage("Saved " + file.getName());
        } catch (IOException ex) {
            JOptionPane.showMessageDialog(
                    this,
                    "Failed to save file: " + ex.getMessage(),
                    "Export Error",
                    JOptionPane.ERROR_MESSAGE
            );
        }
    }

    private static String escapeCsv(String value) {
        String safe = value == null ? "" : value;
        return "\"" + safe.replace("\"", "\"\"") + "\"";
    }

    private static void copyToClipboard(String text) {
        Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(text), null);
    }

    public boolean isPassiveEnabled() {
        return passiveEnabledBox.isSelected();
    }

    public boolean isOnlyInScope() {
        return onlyInScopeBox.isSelected();
    }

    public boolean isScanInlineScripts() {
        return scanInlineScriptsBox.isSelected();
    }

    public void addFindings(List<Finding> findings) {
        if (findings == null || findings.isEmpty()) {
            return;
        }
        SwingUtilities.invokeLater(() -> {
            tableModel.addFindings(findings);
            updateStats();
        });
    }

    public void incrementAnalyzedCount() {
        analyzedCount.incrementAndGet();
        SwingUtilities.invokeLater(this::updateStats);
    }

    public void setStatusMessage(String message) {
        statusSuffix = message == null ? "" : message;
        SwingUtilities.invokeLater(this::updateStats);
    }

    private void updateStats() {
        String base = String.format(
                "Showing %d / %d | Analyzed files: %d",
                table.getRowCount(),
                tableModel.getTotalCount(),
                analyzedCount.get()
        );
        if (statusSuffix != null && !statusSuffix.isBlank()) {
            statsLabel.setText(base + " | " + statusSuffix);
        } else {
            statsLabel.setText(base);
        }
    }
}
