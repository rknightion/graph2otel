// Package scalegraph runs synthetic Graph and OTLP boundaries for the scale harness.
package scalegraph

import "time"

// Scenario describes synthetic populations and rates, not captured payloads.
type Scenario struct {
	Users          int           `json:"users"`
	EntraDevices   int           `json:"entra_devices"`
	ManagedDevices int           `json:"managed_devices"`
	SignInsPerDay  int           `json:"sign_ins_per_day"`
	AuditsPerDay   int           `json:"audits_per_day"`
	PageLatency    time.Duration `json:"graph_page_latency_ns"`
	SinkLatency    time.Duration `json:"otlp_log_response_latency_ns"`
	Batch429Every  int           `json:"batch_429_every"`
	Lookback       time.Duration `json:"lookback_ns"`
	Overlap        time.Duration `json:"overlap_ns,omitempty"`
	Duration       time.Duration `json:"collection_deadline_ns"`
	WindowRuns     int64         `json:"target_window_runs"`
	LossProbe      bool          `json:"loss_probe"`
}

func logCollector(slice string) string {
	switch slice {
	case "interactiveUser":
		return "entra.signins.interactive"
	case "nonInteractiveUser":
		return "entra.signins.non_interactive"
	case "servicePrincipal":
		return "entra.signins.service_principal"
	case "managedIdentity":
		return "entra.signins.managed_identity"
	default:
		return ""
	}
}

// Collectors is the set selected in the test-only composition root.
func (s Scenario) Collectors() []string {
	if s.LossProbe {
		return []string{"entra.signins.interactive"}
	}
	return []string{
		"entra.users", "entra.devices", "intune.devices", "intune.hardware_inventory",
		"entra.signins.interactive", "entra.signins.non_interactive", "entra.signins.service_principal",
		"entra.signins.managed_identity", "entra.directory_audits",
	}
}

// AppInput is passed to the isolated application test process via a scratch file.
type AppInput struct {
	Scenario      Scenario `json:"scenario"`
	GraphEndpoint string   `json:"graph_endpoint"`
	OTLPEndpoint  string   `json:"otlp_endpoint"`
	CheckpointDir string   `json:"checkpoint_dir"`
	ResultPath    string   `json:"result_path"`
}

// AppResult reports measurements only from the collector process, not the fake servers.
type AppResult struct {
	PeakHeapBytes     uint64                `json:"sampled_peak_heap_bytes"`
	PeakRSSBytes      *uint64               `json:"peak_rss_bytes"`
	CheckpointBytes   int64                 `json:"checkpoint_bytes"`
	CheckpointFiles   map[string]int64      `json:"checkpoint_file_bytes"`
	Collectors        map[string]Collection `json:"collectors"`
	LogExportFailures uint64                `json:"app_log_export_failures"`
	DeadlineReached   bool                  `json:"collection_deadline_reached"`
	HardwareFleetCap  *FleetCap             `json:"hardware_fleet_cap_skip,omitempty"`
	DrainError        string                `json:"drain_error,omitempty"`
}

// FleetCap records the app's explicit reason for leaving hardware detail untouched.
// Absence never implies that the app skipped the sweep.
type FleetCap struct {
	FleetSize int64 `json:"fleet_size"`
	Threshold int64 `json:"threshold"`
}

// Collection separates logical Graph rows, emit hand-offs and window progress.
type Collection struct {
	FetchedRows         uint64    `json:"app_fetched_rows"`
	EmittedLogs         uint64    `json:"emitted_logs"`
	EmittedMetricPoints uint64    `json:"emitted_metric_points"`
	Runs                int64     `json:"completed_runs"`
	Failures            int64     `json:"failed_runs"`
	LastError           string    `json:"last_error,omitempty"`
	LastDurationNS      int64     `json:"last_run_duration_ns"`
	CadenceNS           int64     `json:"cadence_ns"`
	Window              *Progress `json:"window,omitempty"`
}

// Progress compares the persisted event watermark to the latest healthy target.
type Progress struct {
	Watermark       *time.Time             `json:"durable_watermark"`
	QueryTarget     *time.Time             `json:"scheduler_target_at_last_run"`
	Target          *time.Time             `json:"watermark_target_at_last_run"`
	TargetGapNS     *int64                 `json:"target_gap_ns"`
	SeenIDs         int                    `json:"seen_ids"`
	KeptUp          *bool                  `json:"kept_up"`
	Ticks           []TickReport           `json:"ticks,omitempty"`
	InterruptedTick *InterruptedTickReport `json:"interrupted_tick,omitempty"`
}

// TickReport records per-tick page, row and transport timing measurements for
// a completed window collector tick.
type TickReport struct {
	Tick               int        `json:"tick"`
	StartedAt          time.Time  `json:"started_at"`
	FinishedAt         time.Time  `json:"finished_at"`
	DurationNS         int64      `json:"duration_ns"`
	Success            bool       `json:"success"`
	Error              string     `json:"error,omitempty"`
	WindowFrom         *time.Time `json:"window_from,omitempty"`
	WindowTo           *time.Time `json:"window_to,omitempty"`
	PagesWalked        uint64     `json:"pages_walked"`
	HTTPAttempts       uint64     `json:"http_attempts"`
	HTTP429            uint64     `json:"http_429"`
	RowsFetched        uint64     `json:"rows_fetched"`
	RowsNew            uint64     `json:"rows_new"`
	RowsDeduped        uint64     `json:"rows_deduped"`
	LimiterWaitNS      int64      `json:"limiter_wait_ns"`
	NetworkRoundTripNS int64      `json:"network_round_trip_ns"`
	ThrottleBackoffNS  int64      `json:"throttle_backoff_ns"`
	RetryWaitNS        int64      `json:"retry_wait_ns"`
}

// InterruptedTickReport records transport measurements for an in-flight window
// tick cancelled at the collection deadline. Row outcomes are not committed on
// shutdown cancellation; source-side totals appear in graph.<collector>.
type InterruptedTickReport struct {
	Tick               int        `json:"tick"`
	StartedAt          time.Time  `json:"started_at"`
	FinishedAt         time.Time  `json:"finished_at"`
	DurationNS         int64      `json:"duration_ns"`
	WindowFrom         *time.Time `json:"window_from,omitempty"`
	WindowTo           *time.Time `json:"window_to,omitempty"`
	PagesWalked        uint64     `json:"pages_walked"`
	HTTPAttempts       uint64     `json:"http_attempts"`
	HTTP429            uint64     `json:"http_429"`
	LimiterWaitNS      int64      `json:"limiter_wait_ns"`
	NetworkRoundTripNS int64      `json:"network_round_trip_ns"`
	ThrottleBackoffNS  int64      `json:"throttle_backoff_ns"`
	RetryWaitNS        int64      `json:"retry_wait_ns"`
}
