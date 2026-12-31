package config

import (
	"errors"
	"fmt"

	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
)

type JobConfig struct {
	MaxJobsPerDevice          int `json:"max_jobs_per_device"`
	MaxArgsBytes              int `json:"max_args_bytes"`
	MaxRetainedJobs           int `json:"max_retained_jobs"`
	DefaultApprovalTTLSeconds int `json:"default_approval_ttl_seconds"`
	QueuedTimeoutSeconds      int `json:"queued_timeout_seconds"`
	DefaultTimeoutSeconds     int `json:"default_timeout_seconds"`
	MaxTimeoutSeconds         int `json:"max_timeout_seconds"`
	OrphanGraceSeconds        int `json:"orphan_grace_seconds"`
	RetentionDays             int `json:"retention_days"`
}

type TelemetryConfig struct {
	ServiceName  string `json:"service_name"`
	OTLPEndpoint string `json:"otlp_endpoint"`
}

func (c *JobConfig) validate() error {
	for _, field := range []struct {
		name          string
		value         *int
		fallback, max int
	}{
		{"max_jobs_per_device", &c.MaxJobsPerDevice, limits.JobSlots, limits.JobSlots},
		{"max_args_bytes", &c.MaxArgsBytes, limits.JobArgumentsBytes, limits.JobArgumentsBytes},
		{"max_retained_jobs", &c.MaxRetainedJobs, limits.JobDefaultMaxRetained, limits.JobMaxRetained},
		{"default_approval_ttl_seconds", &c.DefaultApprovalTTLSeconds, limits.JobDefaultApprovalTTLSeconds, limits.JobMaxApprovalTTLSeconds},
		{"queued_timeout_seconds", &c.QueuedTimeoutSeconds, 300, 86400},
		{"max_timeout_seconds", &c.MaxTimeoutSeconds, limits.JobMaxTimeoutSeconds, limits.JobMaxTimeoutSeconds},
		{"orphan_grace_seconds", &c.OrphanGraceSeconds, 120, 3600},
		{"retention_days", &c.RetentionDays, limits.JobDefaultRetentionDays, limits.JobMaxRetentionDays},
	} {
		if *field.value == 0 {
			*field.value = field.fallback
		}
		if *field.value < 1 || *field.value > field.max {
			return fmt.Errorf("jobs.%s must be between 1 and %d", field.name, field.max)
		}
	}
	if c.DefaultTimeoutSeconds == 0 {
		c.DefaultTimeoutSeconds = min(600, c.MaxTimeoutSeconds)
	}
	if c.DefaultTimeoutSeconds < 1 || c.DefaultTimeoutSeconds > c.MaxTimeoutSeconds {
		return errors.New("jobs.default_timeout_seconds must be between 1 and jobs.max_timeout_seconds")
	}
	return nil
}

// Validate applies the default service name and checks any configured endpoint.
func (c *TelemetryConfig) Validate() error {
	if c.ServiceName == "" {
		c.ServiceName = "ha1bara-remote-mcp-hub"
	}
	if err := limits.ValidateTelemetryServiceName(c.ServiceName); err != nil {
		return err
	}
	if c.OTLPEndpoint == "" {
		return nil
	}
	return limits.ValidateOTLPEndpoint(c.OTLPEndpoint)
}
