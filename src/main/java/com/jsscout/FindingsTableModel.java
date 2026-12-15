package com.jsscout;

import javax.swing.table.AbstractTableModel;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Thread-safe (EDT-confined) table model storing deduplicated JS Scout findings.
 */
public class FindingsTableModel extends AbstractTableModel {

    private static final String[] COLUMNS = {
            "#", "Category", "Finding", "Resolved URL", "Source URL", "Context"
    };

    private final List<Finding> findings = new ArrayList<>();
    private final Set<String> seenKeys = new HashSet<>();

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
            case 2 -> finding.value();
            case 3 -> finding.resolvedUrl();
            case 4 -> finding.sourceUrl();
            case 5 -> finding.context();
            default -> "";
        };
    }

    public int addFindings(List<Finding> candidates) {
        if (candidates == null || candidates.isEmpty()) {
            return 0;
        }
        int startIndex = findings.size();
        int added = 0;
        for (Finding finding : candidates) {
            if (seenKeys.add(finding.dedupeKey())) {
                findings.add(finding);
                added++;
            }
        }
        if (added > 0) {
            fireTableRowsInserted(startIndex, findings.size() - 1);
        }
        return added;
    }

    public void clear() {
        findings.clear();
        seenKeys.clear();
        fireTableDataChanged();
    }

    public Finding getFindingAt(int modelRow) {
        return findings.get(modelRow);
    }

    public int getTotalCount() {
        return findings.size();
    }
}
