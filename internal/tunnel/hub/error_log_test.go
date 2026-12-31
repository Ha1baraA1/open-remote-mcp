package hub

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

type logTestSQLState struct{ state, message string }

func (e logTestSQLState) Error() string    { return e.message }
func (e logTestSQLState) SQLState() string { return e.state }

type logTestDBCode struct{ message string }

func (e logTestDBCode) Error() string { return e.message }
func (e logTestDBCode) Code() int     { return 19 }

func TestSafeErrorSummaryExcludesDatabaseValuesAndCredentials(t *testing.T) {
	secret := "token-secret-password-argument"
	err := errors.Join(
		fmt.Errorf("dsn=%s: %w", secret, errors.New("value="+secret)),
		logTestSQLState{state: "23505", message: "failing row=" + secret},
		logTestDBCode{message: secret}, context.DeadlineExceeded,
	)
	if got := SafeErrorSummary(err); got != "database_code_19,deadline_exceeded,other,sqlstate_23505" || strings.Contains(got, secret) {
		t.Fatalf("unsafe or incomplete error summary: %q", got)
	}
	if got := SafeErrorSummary(logTestSQLState{state: "pass!", message: secret}); got != "other" {
		t.Fatalf("invalid SQLSTATE leaked: %q", got)
	}
}
