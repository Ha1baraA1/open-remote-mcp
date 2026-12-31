package apitest

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/console"
	"github.com/Ha1baraA1/open-remote-mcp/internal/jobs"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
	"github.com/coder/websocket"
)

func TestDisableUserCancelsRemoteJobsBeforeDisconnect(t *testing.T) {
	for _, warning := range []string{"job_cancel_sent_unconfirmed", "job_execution_unknown"} {
		t.Run(warning, func(t *testing.T) {
			f := newFixture(t)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			svc := jobs.NewService(f.db, f.manager.JobBridge(), jobs.Config{})
			attachJobs(t, f, svc)
			f.manager.JobBridge().SetJobHandler(svc)
			token, err := f.db.CreateDeviceOwned(ctx, "pc", "Remote PC", f.bobID)
			testutil.NoError(t, err)
			grant := f.issueGrantFor(t, "running", true, f.bobID)
			job := createConsoleJob(t, f, grant, "pc", "read_file", "job_running")
			if _, err := f.db.StartJob(ctx, job.ID, job.DeviceID, 1); err != nil {
				t.Fatal(err)
			}
			var peer *websocket.Conn
			if warning == "job_cancel_sent_unconfirmed" {
				// A reconnected job has no start reservation on this session.
				srv := httptest.NewServer(f.manager.Handler())
				t.Cleanup(srv.Close)
				reg := testDeviceRegistration("pc", "/workspace", "/bin/sh")
				reg.Jobs.Active = []string{job.ID}
				peer = f.connectDevice(t, ctx, srv, token, reg)
			}
			w := f.json(http.MethodPut, "/api/admin/users/"+f.bobID+"/status", map[string]string{"status": "disabled"}, confirmReauth)
			response := decodeJSON[console.ActionResult](t, w, http.StatusOK)
			testutil.Requiref(t, slices.Equal(response.Warnings, []string{warning}), "unexpected cancellation warnings: %+v", response)
			if peer != nil {
				if env, _ := readConsoleDeviceFrame(t, ctx, peer); env.Type != proto.KindJobCancel || env.ID != job.ID {
					t.Fatalf("expected job cancellation before close, got %+v", env)
				}
				_, _, err := peer.Read(ctx)
				var closeErr websocket.CloseError
				if !errors.As(err, &closeErr) || closeErr.Code != websocket.StatusPolicyViolation || closeErr.Reason != "user_disabled" {
					t.Fatalf("unexpected close: %v", err)
				}
			}
			row, err := f.db.GetJob(ctx, job.ID, false)
			if err != nil || row.Status != store.JobCancelled || row.ErrorCode != "revoked" {
				t.Fatalf("job after disabling owner: %s/%s (%v)", row.Status, row.ErrorCode, err)
			}
		})
	}
}

func TestDisableUserClearsOnlyOwnedUnclaimedSecrets(t *testing.T) {
	f := newFixture(t)
	createDevice := func(id string, changes ...func(*http.Request)) string {
		t.Helper()
		w := f.json(http.MethodPost, "/api/devices", map[string]string{"id": id, "description": id}, changes...)
		return "/api/device-secrets/" + decodeJSON[struct{ SecretKey string }](t, w, http.StatusCreated).SecretKey + "/claim"
	}
	issuePAT := func(name string, changes ...func(*http.Request)) string {
		t.Helper()
		return patClaimPath(createPAT(t, f, name, nil, changes...).SecretKey)
	}

	aliceDevice := createDevice("alice-device")
	bobDevice := createDevice("bob-device", asBob)
	bobPAT := issuePAT("bob-unclaimed", asBob)
	statusPath := "/api/admin/users/" + f.bobID + "/status"

	// Revoking MCP tokens must not discard the separate device credential.
	requireStatus(t, f.json(http.MethodPost, "/api/account/tokens/revoke-all", struct{}{}, confirmReauth), http.StatusOK)
	alicePAT := issuePAT("alice-unclaimed")
	requireStatus(t, f.json(http.MethodPut, statusPath, map[string]string{"status": "disabled"}, confirmReauth), http.StatusOK)
	requireStatus(t, f.request(http.MethodGet, "/api/session", nil, acceptJSON, asBob), http.StatusForbidden)
	requireStatus(t, f.json(http.MethodPut, statusPath, map[string]string{"status": "active"}, confirmReauth), http.StatusOK)
	for _, location := range []string{bobDevice, bobPAT} {
		requireStatus(t, f.json(http.MethodPost, location, struct{}{}, asBob), http.StatusNotFound)
	}
	for _, location := range []string{aliceDevice, alicePAT} {
		secret := decodeJSON[struct{ Token string }](t, f.json(http.MethodPost, location, struct{}{}), http.StatusOK)
		testutil.Require(t, secret.Token != "", "another user's credential was discarded")
	}
	newBobDevice := createDevice("bob-new-device", asBob)
	bobSecret := decodeJSON[struct{ Token string }](t, f.json(http.MethodPost, newBobDevice, struct{}{}, asBob), http.StatusOK)
	testutil.Require(t, bobSecret.Token != "", "reactivated user could not create a new device credential")
}
