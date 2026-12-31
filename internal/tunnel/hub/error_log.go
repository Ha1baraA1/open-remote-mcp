package hub

import (
	"context"
	"maps"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
)

var errorClasses = [...]struct {
	err   error
	class string
}{
	{context.Canceled, "cancelled"},
	{context.DeadlineExceeded, "deadline_exceeded"},
	{store.ErrConflict, "state_conflict"},
	{store.ErrCapacity, "capacity"},
	{ErrJobBusy, "capacity"},
	{store.ErrDenied, "denied"},
	{store.ErrInvalid, "invalid"},
	{ErrJobCompensation, "compensation_failed"},
	{ErrJobSendFailed, "send_failed"},
	{ErrJobOffline, "device_offline"},
	{ErrJobCredentialChanged, "credential_changed"},
	{ErrJobToolDenied, "tool_denied"},
}

// SafeErrorSummary keeps diagnostic error classes without exposing database
// values, connection strings or server-provided messages to logs.
func SafeErrorSummary(err error) string {
	classes := make(map[string]struct{})
	var visit func(error, int)
	visit = func(err error, depth int) {
		if err == nil {
			return
		}
		if depth > 32 {
			classes["other"] = struct{}{}
			return
		}
		for _, known := range errorClasses {
			if err == known.err {
				classes[known.class] = struct{}{}
				return
			}
		}
		if e, ok := err.(interface{ SQLState() string }); ok {
			code := e.SQLState()
			valid := len(code) == 5
			for i := 0; i < len(code) && valid; i++ {
				valid = code[i] >= '0' && code[i] <= '9' || code[i] >= 'A' && code[i] <= 'Z'
			}
			if valid {
				classes["sqlstate_"+code] = struct{}{}
				return
			}
		}
		switch e := err.(type) {
		case interface{ Code() int }:
			classes["database_code_"+strconv.Itoa(e.Code())] = struct{}{}
		case syscall.Errno:
			classes["errno_"+strconv.FormatUint(uint64(e), 10)] = struct{}{}
		case interface{ Unwrap() []error }:
			for _, child := range e.Unwrap() {
				visit(child, depth+1)
			}
		case interface{ Unwrap() error }:
			visit(e.Unwrap(), depth+1)
		default:
			classes["other"] = struct{}{}
		}
	}
	visit(err, 0)
	if err != nil && len(classes) == 0 {
		classes["other"] = struct{}{}
	}
	return strings.Join(slices.Sorted(maps.Keys(classes)), ",")
}
