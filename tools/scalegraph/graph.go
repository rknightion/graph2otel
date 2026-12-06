package scalegraph

import (
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	managedPath  = "/deviceManagement/managedDevices"
	graphOrigin  = "https://graph.microsoft.com"
	reportLimit  = 5
	reportWindow = 10 * time.Second
)

// GraphCounters hold independent source-side observations, not delivery evidence.
type GraphCounters struct {
	Pages          uint64 `json:"successful_pages"`
	TerminalPages  uint64 `json:"terminal_pages"`
	RowsServed     uint64 `json:"rows_served"`
	CountResponses uint64 `json:"count_responses"`
	Requests429    uint64 `json:"http_429"`
	BatchRequests  uint64 `json:"batch_requests"`
	BatchRows      uint64 `json:"batch_rows"`
	Batch429       uint64 `json:"batch_subrequest_429"`
	Rejected       uint64 `json:"unexpected_requests"`
}

// Graph serves only the wire requests used by the synthetic scenario.
type Graph struct {
	s              Scenario
	anchor         time.Time
	origin         time.Time
	mu             sync.Mutex
	recent         []time.Time
	byName         map[string]GraphCounters
	batchThrottled map[int]bool
}

// NewGraph anchors timestamps to the run, avoiding calendar-expiring fixtures.
func NewGraph(s Scenario, anchor time.Time) *Graph {
	return &Graph{
		s: s, anchor: anchor, origin: anchor.Add(-max(3*time.Hour, s.Lookback+time.Hour)),
		byName: map[string]GraphCounters{}, batchThrottled: map[int]bool{},
	}
}

// Snapshot returns a copy after collection, for the public-safe report.
func (g *Graph) Snapshot() map[string]GraphCounters {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make(map[string]GraphCounters, len(g.byName))
	for k, v := range g.byName {
		out[k] = v
	}
	return out
}

func (g *Graph) count(name string, f func(*GraphCounters)) {
	g.mu.Lock()
	defer g.mu.Unlock()
	s := g.byName[name]
	f(&s)
	g.byName[name] = s
}

func (g *Graph) permitReport(now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	for len(g.recent) > 0 && !g.recent[0].After(now.Add(-reportWindow)) {
		g.recent = g.recent[1:]
	}
	if len(g.recent) >= reportLimit {
		return false
	}
	g.recent = append(g.recent, now)
	return true
}

func (g *Graph) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "" {
		g.reject(w, "unmatched", "synthetic Graph must not receive Authorization")
		return
	}
	version, path, ok := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	if !ok || (version != "v1.0" && version != "beta") {
		g.reject(w, "unmatched", "unknown Graph version")
		return
	}
	path = "/" + path
	if version == "beta" && path == "/$batch" && r.Method == http.MethodPost {
		if wait(r.Context(), g.s.PageLatency) {
			g.batch(w, r)
		}
		return
	}
	if r.Method != http.MethodGet {
		g.reject(w, "unmatched", "unknown method")
		return
	}
	switch path {
	case "/auditLogs/signIns", "/auditLogs/directoryAudits":
		g.events(w, r, version, path)
	case "/users", "/users/$count", "/devices", "/devices/$count", managedPath:
		g.population(w, r, version, path)
	case "/deviceManagement/managedDeviceOverview":
		if !wait(r.Context(), g.s.PageLatency) {
			return
		}
		n := g.s.ManagedDevices
		writeJSON(w, http.StatusOK, record{"enrolledDeviceCount": n, "mdmEnrolledCount": n, "dualEnrolledDeviceCount": 0})
		g.count("intune.devices", func(s *GraphCounters) { s.RowsServed++ })
	default:
		g.reject(w, "unmatched", "unknown route")
	}
}

type eventQuery struct {
	from, to                         time.Time
	lowerOpen, upperOpen, descending bool
	slice, name                      string
}

// ParseEventRequest extracts the synthetic window collector name and queried
// [from, to] time range from an auditLogs/signIns or directoryAudits URL.
func ParseEventRequest(rawURL string) (collector string, from, to time.Time, ok bool) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", time.Time{}, time.Time{}, false
	}
	version, path, cut := strings.Cut(strings.TrimPrefix(u.Path, "/"), "/")
	if !cut || (version != "v1.0" && version != "beta") {
		return "", time.Time{}, time.Time{}, false
	}
	path = "/" + path
	if path != "/auditLogs/signIns" && path != "/auditLogs/directoryAudits" {
		return "", time.Time{}, time.Time{}, false
	}
	e, valid := parseEvents(u.Query(), version, path)
	if !valid {
		return "", time.Time{}, time.Time{}, false
	}
	return e.name, e.from, e.to, true
}

func parseEvents(q url.Values, version, path string) (eventQuery, bool) {
	out := eventQuery{name: "entra.directory_audits"}
	field := "activityDateTime"
	if path == "/auditLogs/signIns" {
		field = "createdDateTime"
		out.slice = "interactiveUser"
	}
	parts := strings.Split(q.Get("$filter"), " and ")
	if len(parts) < 2 || len(parts) > 3 {
		return out, false
	}
	a, b := strings.Fields(parts[0]), strings.Fields(parts[1])
	if len(a) != 3 || len(b) != 3 || a[0] != field || b[0] != field ||
		(a[1] != "ge" && a[1] != "gt") || (b[1] != "le" && b[1] != "lt") {
		return out, false
	}
	var fromErr, toErr error
	out.from, fromErr = time.Parse(time.RFC3339Nano, a[2])
	out.to, toErr = time.Parse(time.RFC3339Nano, b[2])
	if fromErr != nil || toErr != nil || out.to.Before(out.from) {
		return out, false
	}
	out.lowerOpen, out.upperOpen = a[1] == "gt", b[1] == "lt"
	if len(parts) == 3 {
		const prefix = "(signInEventTypes/any(t: t eq '"
		const suffix = "'))"
		if out.slice == "" || version != "beta" || !strings.HasPrefix(parts[2], prefix) || !strings.HasSuffix(parts[2], suffix) {
			return out, false
		}
		out.slice = parts[2][len(prefix) : len(parts[2])-len(suffix)]
		if logCollector(out.slice) == "" {
			return out, false
		}
	}
	if out.slice != "" {
		out.name = logCollector(out.slice)
	}
	switch q.Get("$orderby") {
	case field + " asc", field:
	case "", field + " desc":
		out.descending = true
	default:
		return out, false
	}
	return out, true
}

func (g *Graph) events(w http.ResponseWriter, r *http.Request, version, path string) {
	q := r.URL.Query()
	e, ok := parseEvents(q, version, path)
	if !ok {
		g.reject(w, "events", "invalid time window, order or sign-in filter")
		return
	}
	if !g.permitReport(time.Now()) {
		g.count(e.name, func(s *GraphCounters) { s.Requests429++ })
		writeJSON(w, http.StatusTooManyRequests, throttleBody()) // Deliberately no Retry-After.
		return
	}
	rate := g.s.AuditsPerDay
	if e.slice != "" {
		n := g.s.SignInsPerDay
		switch e.slice {
		case "interactiveUser":
			rate = n / 10
			if g.s.LossProbe {
				rate = n
			}
		case "nonInteractiveUser":
			rate = n * 8 / 10
		case "servicePrincipal":
			rate = n/1000*75 + n%1000*75/1000
		case "managedIdentity":
			rate = n - n/10 - n*8/10 - (n/1000*75 + n%1000*75/1000)
		}
	}
	var lo, hi int
	var step time.Duration
	if rate > 0 {
		step = 24 * time.Hour / time.Duration(rate)
		from, to := e.from.Sub(g.origin), e.to.Sub(g.origin)
		if e.lowerOpen {
			from++
		}
		if e.upperOpen {
			to--
		}
		if to >= 0 {
			lo = int((max(from, 0) + step - 1) / step)
			hi = max(lo, int(to/step)+1)
		}
	}
	g.page(w, r, e.name, hi-lo, 1000, func(i int) record {
		if e.descending {
			i = hi - 1 - i
		} else {
			i += lo
		}
		at := g.origin.Add(time.Duration(i) * step)
		if e.slice == "" {
			return audit(i, at)
		}
		row := signIn(i, at, e.slice)
		if version == "beta" {
			row["signInEventTypes"] = []string{e.slice}
		}
		return row
	})
}

func (g *Graph) population(w http.ResponseWriter, r *http.Request, version, path string) {
	q := r.URL.Query()
	name, n, generate := "entra.users", g.s.Users, user
	ceiling := 999 // Repository directory preference / ceiling; not a new live measurement.
	switch strings.TrimSuffix(path, "/$count") {
	case "/devices":
		name, n, generate = "entra.devices", g.s.EntraDevices, entraDevice
	case managedPath:
		name, n, generate = "intune.devices", g.s.ManagedDevices, managedDevice
		if version == "beta" {
			name = "intune.hardware_inventory"
		}
	}
	filter := q.Get("$filter")
	var residues []int
	period := 1
	if filter != "" {
		period = 12
	}
	for i := range period {
		ok, valid := matchesPopulation(filter, generate(i, g.anchor))
		if !valid {
			g.reject(w, name, "unsupported population filter")
			return
		}
		if ok {
			residues = append(residues, i)
		}
	}
	total := n / period * len(residues)
	for _, i := range residues {
		if i < n%period {
			total++
		}
	}
	if strings.HasSuffix(path, "/$count") {
		if r.Header.Get("Accept") != "text/plain" || r.Header.Get("ConsistencyLevel") != "eventual" {
			g.reject(w, name, "count requires text/plain and eventual consistency")
			return
		}
		if wait(r.Context(), g.s.PageLatency) {
			w.Header().Set("Content-Type", "text/plain")
			_, _ = fmt.Fprint(w, total)
			g.count(name, func(s *GraphCounters) { s.CountResponses++ })
		}
		return
	}
	if q.Get("$count") == "true" {
		g.count(name, func(s *GraphCounters) { s.CountResponses++ })
	}
	g.page(w, r, name, total, ceiling, func(i int) record {
		return generate(i/len(residues)*period+residues[i%len(residues)], g.anchor)
	})
}

func matchesPopulation(filter string, row record) (bool, bool) {
	if filter == "" {
		return true, true
	}
	if field, prefix, ok := strings.Cut(strings.TrimPrefix(filter, "startswith("), ",'"); ok && strings.HasPrefix(filter, "startswith(") && strings.HasSuffix(prefix, "')") {
		v, ok := row[field].(string)
		return ok && strings.HasPrefix(v, strings.TrimSuffix(prefix, "')")), ok
	}
	if field, cutoff, ok := strings.Cut(filter, " le "); ok {
		v, ok := row[field].(time.Time)
		if field == "signInActivity/lastSignInDateTime" {
			if activity, present := row["signInActivity"].(record); present {
				v, ok = activity["lastSignInDateTime"].(time.Time)
			}
		}
		t, err := time.Parse(time.RFC3339, cutoff)
		return !v.After(t), ok && err == nil
	}
	anyMatch := false
	for _, or := range strings.Split(filter, " or ") {
		allMatch := true
		for _, term := range strings.Split(or, " and ") {
			field, value, ok := strings.Cut(term, " eq ")
			got, exists := row[field]
			if !ok || !exists {
				return false, false
			}
			switch v := got.(type) {
			case nil:
				allMatch = allMatch && value == "null"
			case string:
				allMatch = allMatch && value == "'"+v+"'"
			case bool:
				allMatch = allMatch && value == strconv.FormatBool(v)
			default:
				return false, false
			}
		}
		anyMatch = anyMatch || allMatch
	}
	return anyMatch, true
}

func (g *Graph) page(w http.ResponseWriter, r *http.Request, name string, total, ceiling int, generate func(int) record) {
	q := r.URL.Query()
	n := 100
	if top := q.Get("$top"); top != "" {
		var err error
		n, err = strconv.Atoi(top)
		if err != nil || n < 1 || n > ceiling {
			g.reject(w, name, "invalid $top")
			return
		}
	} else if pref := strings.TrimPrefix(r.Header.Get("Prefer"), "odata.maxpagesize="); pref != "" {
		if p, err := strconv.Atoi(pref); err == nil && p > 0 {
			n = min(p, ceiling)
		}
	}
	cursor := q.Get("$skiptoken")
	q.Del("$skiptoken")
	binding := sha256.Sum256([]byte(r.URL.Path + "?" + q.Encode()))
	var start int
	if cursor != "" {
		encoded, err := base64.RawURLEncoding.DecodeString(cursor)
		suffix := fmt.Sprintf(":%x", binding[:8])
		var valid bool
		num, valid := strings.CutSuffix(string(encoded), suffix)
		start, _ = strconv.Atoi(num)
		if err != nil || !valid || start <= 0 || start >= total {
			g.reject(w, name, "invalid page cursor")
			return
		}
	}
	if !wait(r.Context(), g.s.PageLatency) {
		return
	}
	end := min(start+n, total)
	rows := make([]record, 0, end-start)
	for i := start; i < end; i++ {
		rows = append(rows, project(generate(i), q.Get("$select")))
	}
	body := record{"value": rows}
	if q.Get("$count") == "true" {
		body["@odata.count"] = total
	}
	if end < total {
		q.Set("$skiptoken", base64.RawURLEncoding.EncodeToString(fmt.Appendf(nil, "%d:%x", end, binding[:8])))
		// Use Graph's real host so the production raw-client host check and next-link
		// handling both run. Only the child process's transport delivers to loopback.
		body["@odata.nextLink"] = graphOrigin + r.URL.Path + "?" + q.Encode()
	}
	if writeJSON(w, http.StatusOK, body) {
		g.count(name, func(s *GraphCounters) {
			s.Pages++
			s.RowsServed += uint64(len(rows))
			if end == total {
				s.TerminalPages++
			}
		})
	}
}

type subrequest struct {
	ID, Method, URL string
}

func (g *Graph) batch(w http.ResponseWriter, r *http.Request) {
	const name = "intune.hardware_inventory"
	var batch struct{ Requests []subrequest }
	reader, err := requestBody(w, r, 1<<20)
	if err != nil {
		g.reject(w, name, "invalid batch encoding")
		return
	}
	defer reader.Close()
	if err := json.NewDecoder(reader).Decode(&batch); err != nil || len(batch.Requests) == 0 || len(batch.Requests) > 20 {
		g.reject(w, name, "expected 1 to 20 batch subrequests")
		return
	}
	responses := make([]record, 0, len(batch.Requests))
	seen := map[string]bool{}
	var rows, limited uint64
	for i := len(batch.Requests) - 1; i >= 0; i-- { // Graph replies need not preserve input order.
		sub := batch.Requests[i]
		u, err := url.ParseRequestURI(sub.URL)
		if err != nil || sub.Method != http.MethodGet || sub.ID == "" || seen[sub.ID] || u.IsAbs() || !strings.HasPrefix(u.Path, managedPath+"/") {
			g.reject(w, name, "invalid batch subrequest")
			return
		}
		seen[sub.ID] = true
		id := strings.TrimPrefix(u.Path, managedPath+"/")
		part, _ := strings.CutPrefix(id, "00000000-0000-4000-8003-")
		parsed, err := strconv.ParseInt(part, 16, 32)
		if err != nil || parsed < 0 || parsed >= int64(g.s.ManagedDevices) {
			g.reject(w, name, "unknown synthetic device")
			return
		}
		idx := int(parsed) // Bounded above by the population, which is an int.
		if uid(3, idx) != id {
			g.reject(w, name, "unknown synthetic device")
			return
		}
		var reply record
		if g.throttleBatchDevice(idx) {
			limited++
			reply = record{"id": sub.ID, "status": http.StatusTooManyRequests, "body": throttleBody()}
		} else {
			rows++
			reply = record{"id": sub.ID, "status": http.StatusOK, "body": project(hardwareDevice(idx, g.anchor), u.Query().Get("$select"))}
		}
		responses = append(responses, reply)
	}
	if writeJSON(w, http.StatusOK, record{"responses": responses}) {
		g.count(name, func(s *GraphCounters) { s.BatchRequests++; s.BatchRows += rows; s.Batch429 += limited })
	}
}

// Throttle a selected device's first attempt only. A caller must retry that
// inner GET to recover it; replaying successful siblings is not necessary.
func (g *Graph) throttleBatchDevice(idx int) bool {
	if g.s.Batch429Every == 0 || (idx+1)%g.s.Batch429Every != 0 {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.batchThrottled[idx] {
		return false
	}
	g.batchThrottled[idx] = true
	return true
}

func throttleBody() record {
	return record{"error": record{"code": "TooManyRequests", "message": "synthetic Graph budget exceeded"}}
}

func (g *Graph) reject(w http.ResponseWriter, name, reason string) {
	g.count(name, func(s *GraphCounters) { s.Rejected++ })
	writeJSON(w, http.StatusBadRequest, record{"error": record{"code": "BadRequest", "message": reason}})
}

func writeJSON(w http.ResponseWriter, status int, body record) bool {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	return json.NewEncoder(w).Encode(body) == nil
}

func requestBody(w http.ResponseWriter, r *http.Request, limit int64) (io.ReadCloser, error) {
	body := http.MaxBytesReader(w, r.Body, limit)
	switch r.Header.Get("Content-Encoding") {
	case "":
		return body, nil
	case "gzip":
		z, err := gzip.NewReader(body)
		if err != nil {
			return nil, err
		}
		return http.MaxBytesReader(w, z, limit), nil
	default:
		return nil, fmt.Errorf("unsupported content encoding")
	}
}

func wait(ctx context.Context, delay time.Duration) bool {
	if delay <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(delay)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}
