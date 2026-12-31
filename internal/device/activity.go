package device

import "time"

// DispatchActivity reports recent enqueues for one grant on one connection.
type DispatchActivity struct {
	LastFileDispatchAt      time.Time `json:"last_file_dispatch_at,omitzero"`
	LastExecutionDispatchAt time.Time `json:"last_execution_dispatch_at,omitzero"`
}
