// Package reportcsv decodes Microsoft Graph usage reports without imposing a report schema.
package reportcsv

import (
	"bytes"
	"encoding/csv"
	"fmt"
)

// Parse returns header-keyed rows from a usage-report CSV. It strips a leading
// UTF-8 BOM and tolerates bare quotes and variable field counts. Missing cells
// are omitted and extra cells are ignored; callers own schema and error policy.
func Parse(data []byte) ([]map[string]string, error) {
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, nil
	}
	rd := csv.NewReader(bytes.NewReader(data))
	rd.LazyQuotes = true
	rd.FieldsPerRecord = -1
	records, err := rd.ReadAll()
	if err != nil {
		return nil, fmt.Errorf("parse csv: %w", err)
	}
	if len(records) < 1 {
		return nil, nil
	}
	header := records[0]
	rows := make([]map[string]string, 0, len(records)-1)
	for _, rec := range records[1:] {
		row := make(map[string]string, len(header))
		for i, h := range header {
			if i < len(rec) {
				row[h] = rec[i]
			}
		}
		rows = append(rows, row)
	}
	return rows, nil
}
