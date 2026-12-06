package scalegraph

import (
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	logs "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	metrics "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	logspb "go.opentelemetry.io/proto/otlp/logs/v1"
	metricspb "go.opentelemetry.io/proto/otlp/metrics/v1"
	"google.golang.org/protobuf/proto"

	"github.com/rknightion/graph2otel/internal/semconv"
)

// Receipt is evidence from decoded OTLP exports, not Graph or emitter counts.
type Receipt struct {
	Logs           uint64 `json:"accepted_logs"`
	DistinctLogIDs uint64 `json:"distinct_log_ids"`
	MetricPoints   uint64 `json:"accepted_metric_points"`
}

// Sink accepts OTLP/HTTP protobuf locally and counts only decoded payloads.
type Sink struct {
	delay       time.Duration
	mu          sync.Mutex
	byName      map[string]Receipt
	ids         map[string]map[string]struct{}
	invalid     uint64
	logRequests uint64
	maxLogBatch uint64
}

// NewSink sets a per-log-export delay to exercise the full OTLP delivery path.
func NewSink(delay time.Duration) *Sink {
	return &Sink{delay: delay, byName: map[string]Receipt{}, ids: map[string]map[string]struct{}{}}
}

// SinkResult captures successful request size and routing, and malformed input.
type SinkResult struct {
	Collectors        map[string]Receipt `json:"collectors"`
	Invalid           uint64             `json:"invalid_requests_or_logs"`
	LogRequests       uint64             `json:"log_requests"`
	LargestLogRequest uint64             `json:"largest_log_request_records"`
}

// Snapshot returns the receiver's observations after the app has drained.
func (s *Sink) Snapshot() SinkResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	byName := make(map[string]Receipt, len(s.byName))
	for name, r := range s.byName {
		r.DistinctLogIDs = uint64(len(s.ids[name]))
		byName[name] = r
	}
	return SinkResult{Collectors: byName, Invalid: s.invalid, LogRequests: s.logRequests, LargestLogRequest: s.maxLogBatch}
}

func (s *Sink) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/x-protobuf" || r.Header.Get("Authorization") != "" {
		s.reject(w)
		return
	}
	reader, err := requestBody(w, r, 64<<20)
	if err != nil {
		s.reject(w)
		return
	}
	defer reader.Close()
	body, err := io.ReadAll(reader)
	if err != nil {
		s.reject(w)
		return
	}
	switch r.URL.Path {
	case "/v1/logs":
		var req logs.ExportLogsServiceRequest
		if err := proto.Unmarshal(body, &req); err != nil {
			s.reject(w)
			return
		}
		if !wait(r.Context(), s.delay) {
			return
		}
		s.acceptLogs(&req)
	case "/v1/metrics":
		var req metrics.ExportMetricsServiceRequest
		if err := proto.Unmarshal(body, &req); err != nil {
			s.reject(w)
			return
		}
		s.acceptMetrics(&req)
	default:
		s.reject(w)
		return
	}
	// Both OTLP success response messages are empty protobufs when there
	// is no partial success or warning.
	w.Header().Set("Content-Type", "application/x-protobuf")
	w.WriteHeader(http.StatusOK)
}

func (s *Sink) reject(w http.ResponseWriter) {
	s.mu.Lock()
	s.invalid++
	s.mu.Unlock()
	http.Error(w, "invalid synthetic OTLP request", http.StatusBadRequest)
}

func (s *Sink) acceptLogs(req *logs.ExportLogsServiceRequest) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.logRequests++
	var batch uint64
	for _, resource := range req.GetResourceLogs() {
		for _, scope := range resource.GetScopeLogs() {
			for _, log := range scope.GetLogRecords() {
				batch++
				name, id := logIdentity(log)
				if name == "" || id == "" || (strings.HasPrefix(name, "entra.") && log.GetTimeUnixNano() == 0) {
					s.invalid++
					continue
				}
				r := s.byName[name]
				r.Logs++
				s.byName[name] = r
				if s.ids[name] == nil {
					s.ids[name] = map[string]struct{}{}
				}
				s.ids[name][id] = struct{}{}
			}
		}
	}
	s.maxLogBatch = max(s.maxLogBatch, batch)
}

func logIdentity(log *logspb.LogRecord) (name, id string) {
	var slice, deviceID string
	for _, a := range log.GetAttributes() {
		switch a.GetKey() {
		case semconv.AttrId:
			id = a.GetValue().GetStringValue()
		case semconv.AttrDeviceId:
			deviceID = a.GetValue().GetStringValue()
		case semconv.AttrSignInEventTypes:
			// The real emitter joins []string into an OTLP string for logs.
			// The synthetic Graph supplies exactly one slice per event; an
			// empty, ambiguous or unknown value will not match logCollector.
			slice = a.GetValue().GetStringValue()
		}
	}
	switch log.GetEventName() {
	case "entra.signin":
		return logCollector(slice), id
	case "entra.directory_audit":
		return "entra.directory_audits", id
	case "intune.managed_device":
		return "intune.devices", id
	case "intune.device_hardware":
		return "intune.hardware_inventory", deviceID
	default:
		return "", ""
	}
}

func (s *Sink) acceptMetrics(req *metrics.ExportMetricsServiceRequest) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, resource := range req.GetResourceMetrics() {
		for _, scope := range resource.GetScopeMetrics() {
			for _, m := range scope.GetMetrics() {
				parts := strings.SplitN(m.GetName(), ".", 3)
				if len(parts) != 3 || (parts[0] != "entra" && parts[0] != "intune") {
					continue // Ignore scheduler, transport and self-observability points.
				}
				name := parts[0] + "." + parts[1]
				r := s.byName[name]
				r.MetricPoints += pointCount(m)
				s.byName[name] = r
			}
		}
	}
}

func pointCount(m *metricspb.Metric) uint64 {
	return uint64(len(m.GetGauge().GetDataPoints())) + uint64(len(m.GetSum().GetDataPoints())) +
		uint64(len(m.GetHistogram().GetDataPoints())) + uint64(len(m.GetExponentialHistogram().GetDataPoints())) +
		uint64(len(m.GetSummary().GetDataPoints()))
}
