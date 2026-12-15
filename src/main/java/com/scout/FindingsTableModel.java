package com.scout;

import javax.swing.table.AbstractTableModel;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Thread-safe (EDT-confined) table model storing deduplicated Scout findings
 * and live HTTP probe metadata.
 */
public class FindingsTableModel extends AbstractTableModel {

    private static final String[] COLUMNS = {
            "#", "Category", "Status", "Length", "Finding", "Resolved URL", "Source URL", "Info / Context"
    };

    private final List<Finding> findings = new ArrayList<>();
    private final Set<String> seenKeys = new HashSet<>();
    private final Map<String, String[]> probeCache = new HashMap<>();

    @Override
    public int getRowCount() {
        return findings.size();
    }

    @Override
    public int getColumnCount() {
        return COLUMNS.length;
    }

    @Override
    public String getColumnName(int column) {
        return COLUMNS[column];
    }

    @Override
    public Class<?> getColumnClass(int columnIndex) {
        return columnIndex == 0 ? Integer.class : String.class;
    }

    @Override
    public Object getValueAt(int rowIndex, int columnIndex) {
        Finding finding = findings.get(rowIndex);
        return switch (columnIndex) {
            case 0 -> rowIndex + 1;
            case 1 -> finding.category().label();
            case 2 -> finding.probeStatus();
            case 3 -> finding.probeLength();
            case 4 -> finding.value();
            case 5 -> finding.resolvedUrl();
            case 6 -> finding.sourceUrl();
            case 7 -> formatInfoAndContext(finding);
            default -> "";
        };
    }

    public int addFindings(List<Finding> candidates) {
        if (candidates == null || candidates.isEmpty()) {
            return 0;
        }
        int startIndex = findings.size();
        int added = 0;
        for (Finding candidate : candidates) {
            if (seenKeys.add(candidate.dedupeKey())) {
                String[] cached = probeCache.get(candidate.resolvedUrl());
                Finding toAdd = cached != null
                        ? candidate.withProbeResult(cached[0], cached[1], cached[2])
                        : candidate;
                findings.add(toAdd);
                added++;
            }
        }
        if (added > 0) {
            fireTableRowsInserted(startIndex, findings.size() - 1);
        }
        return added;
    }

    public void updateProbeResult(String resolvedUrl, String status, String length, String info) {
        if (resolvedUrl == null || resolvedUrl.isBlank()) {
            return;
        }
        String safeStatus = status == null ? "" : status;
        String safeLength = length == null ? "" : length;
        String safeInfo = info == null ? "" : info;
        probeCache.put(resolvedUrl, new String[]{safeStatus, safeLength, safeInfo});

        for (int i = 0; i < findings.size(); i++) {
            Finding current = findings.get(i);
            if (resolvedUrl.equals(current.resolvedUrl())) {
                findings.set(i, current.withProbeResult(safeStatus, safeLength, safeInfo));
                fireTableRowsUpdated(i, i);
            }
        }
    }

    public void clear() {
        findings.clear();
        seenKeys.clear();
        probeCache.clear();
        fireTableDataChanged();
    }

    public Finding getFindingAt(int modelRow) {
        return findings.get(modelRow);
    }

    public int getTotalCount() {
        return findings.size();
    }

    private static String formatInfoAndContext(Finding finding) {
        if (finding.probeInfo().isBlank()) {
            return finding.context();
        }
        if (finding.context().isBlank()) {
            return finding.probeInfo();
        }
        return finding.probeInfo() + " | " + finding.context();
    }
}
