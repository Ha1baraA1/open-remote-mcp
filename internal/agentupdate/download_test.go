package agentupdate

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func testDownloadOffer(serverURL string, payload []byte) agentrelease.Offer {
	return agentrelease.Offer{
		Version: "v1.2.3", OS: "linux", Arch: "amd64", Variant: agentrelease.DefaultVariant, TunnelProto: 2,
		URL: serverURL + "/v1.2.3/linux/amd64/agent", Size: int64(len(payload)),
		SHA256: fmt.Sprintf("%x", sha256.Sum256(payload)),
	}
}

func testDownloadClient(t *testing.T, server *httptest.Server) *http.Client {
	t.Helper()
	client := newDownloadClient()
	transport := client.Transport.(*http.Transport)
	transport.TLSClientConfig = server.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	t.Cleanup(client.CloseIdleConnections)
	return client
}

func testDownloadStage(t *testing.T) *os.File {
	t.Helper()
	stage, err := os.Create(filepath.Join(t.TempDir(), "candidate"))
	testutil.NoError(t, err)
	t.Cleanup(func() { _ = stage.Close() })
	return stage
}

func testGzipPayload(t *testing.T, body []byte, extraLen int) []byte {
	t.Helper()
	var out bytes.Buffer
	w := gzip.NewWriter(&out)
	if extraLen != 0 {
		w.Extra = make([]byte, extraLen)
	}
	if _, err := w.Write(body); err != nil {
		t.Fatal(err)
	}
	testutil.NoError(t, w.Close())
	return out.Bytes()
}

func requireDownloadReason(t *testing.T, err error, want Reason) {
	t.Helper()
	var updateErr *Error
	testutil.Requiref(t, errors.As(err, &updateErr) && updateErr.Reason == want, "download error = %v, want reason %q", err, want)
}

func TestDownloadChecksEncodingAndIntegrity(t *testing.T) {
	payload := []byte("agent executable bytes")
	compressed := testGzipPayload(t, payload, 0)
	wrongCRC := slices.Clone(compressed)
	wrongCRC[len(wrongCRC)-8] ^= 1
	wrongISize := slices.Clone(compressed)
	wrongISize[len(wrongISize)-4] ^= 1
	wireOverflow := testGzipPayload(t, payload[:1], 65535)
	largePayload := testGzipPayload(t, bytes.Repeat([]byte{'a'}, 128<<10), 0)
	for _, tc := range []struct {
		name          string
		encoding      []string
		body          []byte
		payload       []byte
		unknownLength bool
		want          Reason
	}{
		{name: "identity", encoding: []string{"identity"}, body: payload, payload: payload},
		{name: "gzip", encoding: []string{"gzip"}, body: compressed, payload: payload},
		{name: "identity length mismatch", body: payload[:1], payload: payload, want: ReasonChecksumMismatch},
		{name: "identity extra bytes", body: payload, payload: payload[:1], unknownLength: true, want: ReasonChecksumMismatch},
		{name: "identity sha256 mismatch", body: payload, payload: bytes.Repeat([]byte{'0'}, len(payload)), want: ReasonChecksumMismatch},
		{name: "unsupported encoding", encoding: []string{"br"}, body: payload, payload: payload, want: ReasonDownloadFailed},
		{name: "encoding list", encoding: []string{"gzip, identity"}, body: compressed, payload: payload, want: ReasonDownloadFailed},
		{name: "repeated encoding", encoding: []string{"gzip", "gzip"}, body: compressed, payload: payload, want: ReasonDownloadFailed},
		{name: "bad gzip CRC", encoding: []string{"gzip"}, body: wrongCRC, payload: payload, want: ReasonDownloadFailed},
		{name: "bad gzip ISIZE", encoding: []string{"gzip"}, body: wrongISize, payload: payload, want: ReasonDownloadFailed},
		{name: "gzip trailing bytes", encoding: []string{"gzip"}, body: append(slices.Clone(compressed), 'x'), payload: payload, want: ReasonDownloadFailed},
		{name: "gzip second member", encoding: []string{"gzip"}, body: append(slices.Clone(compressed), compressed...), payload: payload, want: ReasonDownloadFailed},
		{name: "gzip wire length above limit", encoding: []string{"gzip"}, body: wireOverflow, payload: payload[:1], want: ReasonDownloadFailed},
		{name: "gzip streamed wire limit", encoding: []string{"gzip"}, body: wireOverflow, payload: payload[:1], unknownLength: true, want: ReasonDownloadFailed},
		{name: "gzip expanded length above limit", encoding: []string{"gzip"}, body: largePayload, payload: payload, want: ReasonChecksumMismatch},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if r.Header.Get("Accept-Encoding") != "gzip" || r.Header.Get("Authorization") != "" ||
					r.Header.Get("Cookie") != "" || r.Header.Get("X-Device-Id") != "" {
					t.Error("unexpected Agent download request headers")
				}
				for _, encoding := range tc.encoding {
					w.Header().Add("Content-Encoding", encoding)
				}
				if tc.unknownLength {
					w.(http.Flusher).Flush()
				} else {
					w.Header().Set("Content-Length", strconv.Itoa(len(tc.body)))
				}
				_, _ = w.Write(tc.body)
			}))
			t.Cleanup(server.Close)
			stage := testDownloadStage(t)
			offer := testDownloadOffer(server.URL, tc.payload)
			err := download(t.Context(), testDownloadClient(t, server), stage, offer)
			if tc.want != "" {
				requireDownloadReason(t, err, tc.want)
			} else {
				testutil.NoError(t, err)
				got, err := os.ReadFile(stage.Name())
				testutil.Requiref(t, err == nil && bytes.Equal(got, tc.payload), "staged body = %q, error = %v", got, err)
			}
			info, err := stage.Stat()
			testutil.NoError(t, err)
			if requests.Load() != 1 || info.Size() > offer.Size+1 {
				t.Fatalf("requests = %d, bytes staged = %d, offer size = %d", requests.Load(), info.Size(), offer.Size)
			}
		})
	}
}

func TestDownloadRetriesWithTheSameTruncatedStage(t *testing.T) {
	stage := testDownloadStage(t)
	before, err := stage.Stat()
	testutil.NoError(t, err)
	payload := []byte("new Agent binary")
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempt := requests.Add(1)
		info, err := os.Stat(stage.Name())
		if err != nil || info.Size() != 0 || !os.SameFile(before, info) {
			t.Errorf("attempt %d: stage did not retain identity and reset to zero bytes, error = %v", attempt, err)
		}
		if attempt == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
		if attempt == 2 {
			_, _ = w.Write(payload[:3])
			return
		}
		_, _ = w.Write(payload)
	}))
	t.Cleanup(server.Close)
	var backoffs []time.Duration
	wait := func(_ context.Context, delay time.Duration) error {
		backoffs = append(backoffs, delay)
		if len(backoffs) == 2 {
			info, err := stage.Stat()
			if err != nil || info.Size() != 3 || !os.SameFile(before, info) {
				t.Fatalf("truncated attempt did not leave three bytes in the stage, error = %v", err)
			}
		}
		return nil
	}
	testutil.NoError(t, downloadWithRetryWait(t.Context(), testDownloadClient(t, server), stage, testDownloadOffer(server.URL, payload), wait))
	if requests.Load() != 3 || len(backoffs) != 2 || backoffs[0] < 2*time.Second || backoffs[0] > 2500*time.Millisecond ||
		backoffs[1] < 6*time.Second || backoffs[1] > 7500*time.Millisecond {
		t.Fatalf("requests = %d, retry delays = %v", requests.Load(), backoffs)
	}
	got, err := os.ReadFile(stage.Name())
	testutil.Requiref(t, err == nil && bytes.Equal(got, payload), "staged body = %q, error = %v", got, err)
}

func TestDownloadStatusAndTruncatedGzipRetryLimit(t *testing.T) {
	payload := []byte("agent")
	compressed := testGzipPayload(t, payload, 0)
	for _, tc := range []struct {
		name string
		code int
		want int32
	}{
		{name: "redirect", code: http.StatusFound, want: 1},
		{name: "not found", code: http.StatusNotFound, want: 1},
		{name: "not implemented", code: http.StatusNotImplemented, want: 1},
		{name: "rate limited", code: http.StatusTooManyRequests, want: 3},
		{name: "truncated gzip trailer", code: http.StatusOK, want: 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if tc.code == http.StatusOK {
					w.Header().Set("Content-Encoding", "gzip")
					_, _ = w.Write(compressed[:len(compressed)-1])
					return
				}
				if tc.code == http.StatusFound {
					w.Header().Set("Location", "/redirect-target")
				}
				w.WriteHeader(tc.code)
			}))
			t.Cleanup(server.Close)
			err := downloadWithRetryWait(t.Context(), testDownloadClient(t, server), testDownloadStage(t),
				testDownloadOffer(server.URL, payload), func(context.Context, time.Duration) error { return nil })
			requireDownloadReason(t, err, ReasonDownloadFailed)
			if got := requests.Load(); got != tc.want {
				t.Fatalf("requests = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestDownloadCancellationWhileReconnecting(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(server.Close)
	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	stopped := errors.New("stop update")
	wait := func(ctx context.Context, delay time.Duration) error {
		cancel(stopped)
		return waitDownloadRetry(ctx, delay)
	}
	err := downloadWithRetryWait(ctx, testDownloadClient(t, server), testDownloadStage(t),
		testDownloadOffer(server.URL, []byte("agent")), wait)
	requireDownloadReason(t, err, ReasonCanceled)
	if !errors.Is(err, stopped) || requests.Load() != 1 {
		t.Fatalf("error = %v, requests = %d", err, requests.Load())
	}
}

func TestDownloadDoesNotRetryLocalWriteFailure(t *testing.T) {
	payload := []byte("agent")
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		_, _ = w.Write(payload)
	}))
	t.Cleanup(server.Close)
	stage := testDownloadStage(t)
	testutil.NoError(t, stage.Close())
	err := downloadWithRetryWait(t.Context(), testDownloadClient(t, server), stage, testDownloadOffer(server.URL, payload),
		func(context.Context, time.Duration) error { return nil })
	requireDownloadReason(t, err, ReasonIOError)
	if !errors.Is(err, os.ErrClosed) || requests.Load() != 1 {
		t.Fatalf("error = %v, requests = %d", err, requests.Load())
	}
}

func TestDownloadBodyStallInterruptsTLSReads(t *testing.T) {
	payload := make([]byte, 2*minProgressBytes)
	for _, tc := range []struct {
		name      string
		proto     int
		initial   string
		writeDrip bool
	}{
		{name: "blackhole", proto: 1},
		{name: "slow drip", proto: 2, initial: "a", writeDrip: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			done := make(chan struct{})
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				defer close(done)
				if r.ProtoMajor != tc.proto {
					t.Errorf("HTTP protocol major = %d, want %d", r.ProtoMajor, tc.proto)
				}
				w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
				w.WriteHeader(http.StatusOK)
				if tc.initial != "" {
					_, _ = io.WriteString(w, tc.initial)
				}
				w.(http.Flusher).Flush()
				if !tc.writeDrip {
					<-r.Context().Done()
					return
				}
				ticker := time.NewTicker(5 * time.Millisecond)
				defer ticker.Stop()
				for {
					select {
					case <-r.Context().Done():
						return
					case <-ticker.C:
						if _, err := io.WriteString(w, "b"); err != nil {
							return
						}
						w.(http.Flusher).Flush()
					}
				}
			}))
			server.EnableHTTP2 = tc.proto == 2
			server.StartTLS()
			t.Cleanup(server.Close)
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			retry, err := downloadAttempt(ctx, testDownloadClient(t, server), testDownloadStage(t), testDownloadOffer(server.URL, payload), 100*time.Millisecond)
			requireDownloadReason(t, err, ReasonDownloadFailed)
			testutil.Requiref(t, retry && errors.Is(err, errDownloadStalled), "retry = %v, error = %v", retry, err)
			select {
			case <-done:
			case <-ctx.Done():
				t.Fatal("stalled request remained active on the server")
			}
		})
	}
}

func TestStallReaderRenewsOnlyAfterCumulativeProgress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancelCause(t.Context())
		defer cancel(nil)
		input := io.NopCloser(bytes.NewReader(make([]byte, minProgressBytes)))
		reader := newStallReader(input, stallTimeout, cancel)
		defer reader.Close()
		half := make([]byte, minProgressBytes/2)
		time.Sleep(10 * time.Second)
		if _, err := io.ReadFull(reader, half); err != nil {
			t.Fatal(err)
		}
		time.Sleep(10 * time.Second)
		if _, err := io.ReadFull(reader, half); err != nil {
			t.Fatal(err)
		}
		time.Sleep(29 * time.Second)
		if err := context.Cause(ctx); err != nil {
			t.Fatalf("4 KiB did not renew the stall window: %v", err)
		}
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if !errors.Is(context.Cause(ctx), errDownloadStalled) {
			t.Fatalf("wait after last progress returned %v", context.Cause(ctx))
		}
	})
}
