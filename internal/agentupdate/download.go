package agentupdate

import (
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
)

const (
	dialTimeout           = 10 * time.Second
	tlsHandshakeTimeout   = 10 * time.Second
	responseHeaderTimeout = 20 * time.Second
	stallTimeout          = 30 * time.Second
	minProgressBytes      = 4 << 10
	maxAttemptDuration    = 10 * time.Minute
	maxDownloadAttempts   = 3
)

var errDownloadStalled = errors.New("Agent download stalled")

func newDownloadClient() *http.Client {
	dialer := &net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}
	return &http.Client{
		Transport: &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			DialContext:           dialer.DialContext,
			ForceAttemptHTTP2:     true,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   tlsHandshakeTimeout,
			ResponseHeaderTimeout: responseHeaderTimeout,
			DisableCompression:    true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// download consumes a validated offer and reuses the installer-owned stage
// handle across all attempts.
func download(ctx context.Context, client *http.Client, stage *os.File, offer agentrelease.Offer) error {
	return downloadWithRetryWait(ctx, client, stage, offer, waitDownloadRetry)
}

func downloadWithRetryWait(ctx context.Context, client *http.Client, stage *os.File, offer agentrelease.Offer, wait func(context.Context, time.Duration) error) error {
	for attempt := 1; ; attempt++ {
		if cause := context.Cause(ctx); cause != nil {
			return &Error{Reason: ReasonCanceled, Err: cause}
		}
		if attempt > 1 {
			if _, err := stage.Seek(0, io.SeekStart); err != nil {
				return &Error{Reason: ReasonIOError, Err: fmt.Errorf("rewind staged Agent: %w", err)}
			}
			if err := stage.Truncate(0); err != nil {
				return &Error{Reason: ReasonIOError, Err: fmt.Errorf("truncate staged Agent: %w", err)}
			}
		}
		retry, err := downloadAttempt(ctx, client, stage, offer, stallTimeout)
		if ctx.Err() != nil {
			return &Error{Reason: ReasonCanceled, Err: context.Cause(ctx)}
		}
		if !retry || attempt == maxDownloadAttempts {
			return err
		}
		delay := 2 * time.Second
		if attempt == 2 {
			delay = 6 * time.Second
		}
		delay += time.Duration(rand.Int64N(int64(delay/4) + 1))
		if err := wait(ctx, delay); err != nil {
			return &Error{Reason: ReasonCanceled, Err: err}
		}
	}
}

func waitDownloadRetry(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return context.Cause(ctx)
	}
}

func downloadAttempt(ctx context.Context, client *http.Client, stage *os.File, offer agentrelease.Offer, idleFor time.Duration) (retry bool, err error) {
	attemptCtx, cancelAttempt := context.WithTimeout(ctx, maxAttemptDuration)
	defer cancelAttempt()
	readCtx, cancelRead := context.WithCancelCause(attemptCtx)
	defer cancelRead(nil)

	req, err := http.NewRequestWithContext(readCtx, http.MethodGet, offer.URL, nil)
	if err != nil {
		return false, &Error{Reason: ReasonDownloadFailed, Err: errors.New("invalid Agent download URL")}
	}
	req.Header.Set("Accept-Encoding", "gzip")
	res, err := client.Do(req)
	if err != nil {
		return classifyDownloadTransferError(readCtx, err)
	}
	if res.StatusCode != http.StatusOK {
		_ = res.Body.Close()
		return retryableDownloadStatus(res.StatusCode), &Error{
			Reason: ReasonDownloadFailed, Err: fmt.Errorf("Agent download returned HTTP %d", res.StatusCode),
		}
	}
	body := newStallReader(res.Body, idleFor, cancelRead)
	defer body.Close()
	if err := writeDownloadBody(stageWriter{stage}, body, res, offer); err != nil {
		return classifyDownloadTransferError(readCtx, err)
	}
	if err := context.Cause(readCtx); err != nil {
		return classifyDownloadTransferError(readCtx, err)
	}
	return false, nil
}

func retryableDownloadStatus(status int) bool {
	switch status {
	case http.StatusTooManyRequests, http.StatusInternalServerError, http.StatusBadGateway,
		http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	default:
		return false
	}
}

func classifyDownloadTransferError(ctx context.Context, err error) (retry bool, classified error) {
	var terminal *Error
	if errors.As(err, &terminal) {
		return false, err
	}
	if cause := context.Cause(ctx); cause != nil {
		err = cause
	} else if requestErr, ok := err.(*url.Error); ok {
		// The transport's cause has the useful detail without the full URL.
		err = requestErr.Err
	}
	var networkErr net.Error
	var certificateErr *tls.CertificateVerificationError
	retry = !errors.As(err, &certificateErr) && (errors.Is(err, errDownloadStalled) ||
		errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) || errors.As(err, &networkErr))
	return retry, &Error{Reason: ReasonDownloadFailed, Err: err}
}

type stallReader struct {
	body    io.ReadCloser
	timer   *time.Timer
	idleFor time.Duration
	bytes   int
}

func newStallReader(body io.ReadCloser, idleFor time.Duration, cancel context.CancelCauseFunc) *stallReader {
	return &stallReader{
		body:    body,
		idleFor: idleFor,
		timer:   time.AfterFunc(idleFor, func() { cancel(errDownloadStalled) }),
	}
}

func (r *stallReader) Read(p []byte) (int, error) {
	n, err := r.body.Read(p)
	r.bytes += n
	if r.bytes >= minProgressBytes {
		r.bytes %= minProgressBytes
		r.timer.Reset(r.idleFor)
	}
	return n, err
}

func (r *stallReader) Close() error {
	r.timer.Stop()
	return r.body.Close()
}

type stageWriter struct{ file *os.File }

func (w stageWriter) Write(p []byte) (int, error) {
	n, err := w.file.Write(p)
	if err != nil {
		err = &Error{Reason: ReasonIOError, Err: fmt.Errorf("write staged Agent: %w", err)}
	}
	return n, err
}

func writeDownloadBody(dst io.Writer, body io.Reader, res *http.Response, offer agentrelease.Offer) error {
	encodings := res.Header.Values("Content-Encoding")
	if len(encodings) <= 1 {
		switch strings.ToLower(strings.TrimSpace(res.Header.Get("Content-Encoding"))) {
		case "", "identity":
			if res.ContentLength >= 0 && res.ContentLength != offer.Size {
				return &Error{Reason: ReasonChecksumMismatch, Err: errors.New("Agent download size does not match the release")}
			}
			return copyVerified(dst, body, offer)
		case "gzip":
			return copyGzipVerified(dst, body, res.ContentLength, offer)
		}
	}
	return &Error{Reason: ReasonDownloadFailed, Err: errors.New("unsupported Agent download content encoding")}
}

func copyGzipVerified(dst io.Writer, body io.Reader, contentLength int64, offer agentrelease.Offer) error {
	maxWire := min(agentrelease.MaxAssetSize, offer.Size+offer.Size/10+(64<<10))
	wireLimit := &Error{Reason: ReasonDownloadFailed, Err: errors.New("compressed Agent download exceeds the wire limit")}
	if contentLength > maxWire {
		return wireLimit
	}
	wire := &io.LimitedReader{R: body, N: maxWire + 1}
	// gzip uses ReadByte to preserve the boundary of the first member. Keep
	// the same buffered reader for checking for trailing bytes afterward.
	buffered := bufio.NewReader(wire)
	gz, err := gzip.NewReader(buffered)
	if wire.N == 0 {
		return wireLimit
	}
	if err != nil {
		return err
	}
	defer gz.Close()
	gz.Multistream(false)
	// Reading to EOF verifies CRC32 and ISIZE. Close does not verify them.
	err = copyVerified(dst, gz, offer)
	if wire.N == 0 {
		return wireLimit
	}
	if err != nil {
		return err
	}
	_, err = buffered.ReadByte()
	if wire.N == 0 {
		return wireLimit
	}
	if err == nil {
		return &Error{Reason: ReasonDownloadFailed, Err: errors.New("trailing data after compressed Agent download")}
	}
	if err != io.EOF {
		return err
	}
	return nil
}

func copyVerified(dst io.Writer, src io.Reader, offer agentrelease.Offer) error {
	digest := sha256.New()
	n, err := io.Copy(io.MultiWriter(dst, digest), io.LimitReader(src, offer.Size+1))
	if err != nil {
		return err
	}
	if n != offer.Size {
		return &Error{Reason: ReasonChecksumMismatch, Err: errors.New("Agent download size does not match the release")}
	}
	if hex.EncodeToString(digest.Sum(nil)) != offer.SHA256 {
		return &Error{Reason: ReasonChecksumMismatch, Err: errors.New("Agent SHA-256 does not match the release")}
	}
	return nil
}
