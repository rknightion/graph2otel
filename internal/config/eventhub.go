package config

import (
	"errors"
	"net/url"
	"strings"
)

// EventHubIngestConfig identifies a dedicated diagnostic hub and consumer group
// for one tenant. The connection string is never stored in configuration.
type EventHubIngestConfig struct {
	Namespace            string `yaml:"namespace"`
	Hub                  string `yaml:"hub"`
	ConsumerGroup        string `yaml:"consumer_group"`
	ConnectionStringFile string `yaml:"connection_string_file"`
}

// Configured reports whether the operator supplied an Event Hub block.
func (e EventHubIngestConfig) Configured() bool { return e != (EventHubIngestConfig{}) }

func (e EventHubIngestConfig) validate() error {
	if !e.Configured() {
		return nil
	}
	u, err := url.Parse("sb://" + e.Namespace)
	if err != nil || u.Hostname() == "" || u.Host != e.Namespace || u.User != nil || u.Path != "" ||
		u.RawQuery != "" || u.Fragment != "" || (e.ConnectionStringFile == "" && u.Port() != "") {
		return errors.New("namespace must be a bare Event Hubs namespace host")
	}
	if !validEventHubName(e.Hub, 256) || !validEventHubName(e.ConsumerGroup, 50) {
		return errors.New("hub and consumer_group must be non-empty names")
	}
	return nil
}

func validEventHubName(s string, limit int) bool {
	if s == "" || len(s) > limit {
		return false
	}
	return strings.IndexFunc(s, func(r rune) bool {
		alphanumeric := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9'
		return !alphanumeric && !strings.ContainsRune("-_.$", r)
	}) == -1
}

// TenantEventHub returns the opt-in hub for tenantID, or an unset block.
func (c *Config) TenantEventHub(tenantID string) EventHubIngestConfig {
	for _, tenant := range c.Tenants {
		if tenant.TenantID == tenantID {
			return tenant.EventHubIngest
		}
	}
	return EventHubIngestConfig{}
}
