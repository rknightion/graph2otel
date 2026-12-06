package exportjob

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/rknightion/graph2otel/internal/recordoutcome"
	"github.com/rknightion/graph2otel/internal/telemetry"
)

// maxDecompressedBytes is a separate budget from the SAS download limit. It
// covers all bytes read from the report entry, including headers and padding.
const maxDecompressedBytes = 256 << 20

// ErrDecompressedSize means the uncompressed report exceeded the byte budget.
var ErrDecompressedSize = errors.New("decompressed report exceeds maximum size")

// RecordError records a run-level export error without inventing a source row.
func RecordError(r *recordoutcome.Recorder, err error) {
	if errors.Is(err, ErrDecompressedSize) {
		r.Cause(recordoutcome.CauseDecodeError)
		return
	}
	r.Cause(recordoutcome.CauseForError(err))
}

// VisitRows consumes an export row by row and returns the number handed to
// visit, even if the export then fails. The production Client streams; older
// Runner implementations can still supply a complete slice. Callers should
// only publish a report-wide snapshot on success.
func VisitRows(ctx context.Context, runner Runner, req Request, e telemetry.Emitter, visit func(Row)) (uint64, error) {
	if stream, ok := runner.(interface {
		VisitRows(context.Context, Request, telemetry.Emitter, func(Row)) error
	}); ok {
		var count uint64
		err := stream.VisitRows(ctx, req, e, func(row Row) {
			visit(row)
			count++
		})
		return count, err
	}
	rows, err := runner.Export(ctx, req, e)
	if err != nil {
		return 0, err
	}
	for _, row := range rows {
		visit(row)
	}
	return uint64(len(rows)), nil
}

func visitZIPRows(ctx context.Context, payload []byte, format Format, limit int64, visit func(Row)) error {
	zr, err := zip.NewReader(bytes.NewReader(payload), int64(len(payload)))
	if err != nil {
		return fmt.Errorf("open zip: %w", err)
	}
	if len(zr.File) == 0 {
		return errors.New("zip has no entries")
	}
	// Intune exports carry a single report. Keep selecting the first entry as
	// before; later entries are never inflated and cannot spend the budget.
	f := zr.File[0]
	if limit < 0 || f.UncompressedSize64 > uint64(limit) {
		return decompressedSizeError(limit)
	}
	rc, err := f.Open()
	if err != nil {
		return fmt.Errorf("open zip entry %s: %w", f.Name, err)
	}
	defer rc.Close()

	// Do not trust the ZIP directory alone. Enforce the budget on actual
	// reads, and require the underlying ZIP reader to reach its CRC check.
	r := &reportReader{ctx: ctx, src: rc, remaining: limit, limit: limit}
	if format == FormatJSON {
		err = visitJSONRows(r, visit)
	} else {
		err = visitCSVRows(r, visit)
	}
	if r.err != nil && !errors.Is(r.err, io.EOF) {
		err = r.err // prefer a transport or size error to a decoder's syntax error
	}
	if err != nil {
		return fmt.Errorf("parse %s entry: %w", format, err)
	}
	// JSON accepts the first value, as before. Drain any remaining bytes to
	// enforce the same cap and integrity check even after the value ends.
	if _, err := io.Copy(io.Discard, r); err != nil {
		return fmt.Errorf("finish zip entry: %w", err)
	}
	return ctx.Err()
}

func decompressedSizeError(limit int64) error {
	return fmt.Errorf("%w of %d bytes", ErrDecompressedSize, limit)
}

// reportReader never reports an overlong entry as EOF. Retain the terminal
// error even if a decoder read ahead and stopped before consuming it.
type reportReader struct {
	ctx              context.Context
	src              io.Reader
	remaining, limit int64
	err              error
}

func (r *reportReader) Read(p []byte) (int, error) {
	if r.err != nil {
		return 0, r.err
	}
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	if len(p) == 0 {
		return 0, nil
	}
	if r.remaining == 0 {
		// Distinguish an exact-limit report from a truncated prefix.
		n, err := r.src.Read(p[:1])
		if n > 0 {
			err = decompressedSizeError(r.limit)
		}
		r.err = err
		return 0, err
	}
	if int64(len(p)) > r.remaining {
		p = p[:r.remaining]
	}
	n, err := r.src.Read(p)
	r.remaining -= int64(n)
	r.err = err
	return n, err
}

func visitCSVRows(input io.Reader, visit func(Row)) error {
	in := bufio.NewReader(input)
	bom := []byte{0xEF, 0xBB, 0xBF}
	prefix, err := in.Peek(len(bom))
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	if bytes.Equal(prefix, bom) {
		_, _ = in.Discard(len(bom))
	}
	r := csv.NewReader(in)
	r.LazyQuotes = true    // live exports may carry bare quotes in unquoted fields
	r.FieldsPerRecord = -1 // Intune rows can vary in field count
	header, err := r.Read()
	if errors.Is(err, io.EOF) {
		return nil
	}
	if err != nil {
		return err
	}
	// Reuse the record slice, not its strings or the caller's row map.
	r.ReuseRecord = true
	for {
		rec, err := r.Read()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		row := make(Row, min(len(header), len(rec)))
		for i, h := range header[:min(len(header), len(rec))] {
			row[h] = rec[i]
		}
		visit(row)
	}
}

// visitJSONRows accepts a bare array or a values wrapper. UseNumber keeps
// large numeric values exact. Only one row is decoded into an object at a time.
func visitJSONRows(in io.Reader, visit func(Row)) error {
	d := json.NewDecoder(in)
	d.UseNumber()
	tok, err := d.Token()
	if err != nil {
		return err
	}
	switch tok {
	case json.Delim('['):
		return visitJSONArray(d, visit)
	case json.Delim('{'):
		seenValues := false
		for d.More() {
			key, err := d.Token()
			if err != nil {
				return err
			}
			if !strings.EqualFold(key.(string), "values") {
				if err := skipJSONValue(d); err != nil {
					return err
				}
				continue
			}
			// Do not combine two arrays into a fabricated report.
			if seenValues {
				return errors.New("duplicate JSON values field")
			}
			seenValues = true
			value, err := d.Token()
			if err != nil {
				return err
			}
			switch value {
			case nil:
			case json.Delim('['):
				if err := visitJSONArray(d, visit); err != nil {
					return err
				}
			default:
				return errors.New("expected JSON values array or null")
			}
		}
		_, err = d.Token() // closing brace
		return err
	case nil: // null decoded as an empty wrapper before streaming, too
		return nil
	default:
		return errors.New("expected JSON array or object")
	}
}

func visitJSONArray(d *json.Decoder, visit func(Row)) error {
	for d.More() {
		var obj map[string]any
		if err := d.Decode(&obj); err != nil {
			return err
		}
		row := make(Row, len(obj))
		for k, v := range obj {
			row[k] = jsonValueToString(v)
		}
		visit(row)
	}
	_, err := d.Token() // closing bracket
	return err
}

func skipJSONValue(d *json.Decoder) error {
	depth := 0
	for {
		tok, err := d.Token()
		if err != nil {
			return err
		}
		switch tok {
		case json.Delim('['), json.Delim('{'):
			depth++
		case json.Delim(']'), json.Delim('}'):
			depth--
		}
		if depth <= 0 {
			return nil
		}
	}
}
