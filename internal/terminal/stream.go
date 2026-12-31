package terminal

import (
	"io"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
)

const (
	progressChunkBytes = limits.JobProgressChunkBytes
	progressInterval   = 500 * time.Millisecond
)

// commandWriters keeps the bounded final output independent of progress. The
// sink is called serially and must return promptly so command pipes keep draining.
func commandWriters(stdout, stderr io.Writer, sink device.ProgressSink) (io.Writer, io.Writer, func()) {
	if sink == nil {
		return stdout, stderr, func() {}
	}
	p := &commandProgress{sink: sink, stop: make(chan struct{}), done: make(chan struct{})}
	p.stdout = progressWriter{output: stdout, progress: p, stream: "stdout"}
	p.stderr = progressWriter{output: stderr, progress: p, stream: "stderr"}
	go p.run()
	return &p.stdout, &p.stderr, p.close
}

type commandProgress struct {
	mu             sync.Mutex
	sink           device.ProgressSink
	stdout, stderr progressWriter
	stop, done     chan struct{}
}

type progressWriter struct {
	output   io.Writer
	progress *commandProgress
	stream   string
	text     []byte
	partial  []byte
}

func (w *progressWriter) Write(data []byte) (int, error) {
	n, err := w.output.Write(data)
	w.progress.mu.Lock()
	defer w.progress.mu.Unlock()
	if len(w.partial) != 0 {
		data = append(w.partial, data...)
		w.partial = nil
	}
	end := len(data) - limits.TrailingIncompleteUTF8(data)
	if end < len(data) {
		w.partial = append(w.partial, data[end:]...)
	}
	valid := data[:end]
	if utf8.Valid(valid) {
		w.appendValid(valid)
		return n, err
	}
	for len(valid) > 0 {
		r, size := utf8.DecodeRune(valid)
		if r == utf8.RuneError && size == 1 {
			w.appendValid([]byte("\uFFFD"))
		} else {
			w.appendValid(valid[:size])
		}
		valid = valid[size:]
	}
	return n, err
}

func (w *progressWriter) appendValid(data []byte) {
	for len(data) > 0 {
		cut := min(len(data), progressChunkBytes-len(w.text))
		if cut < len(data) {
			// Flush a short chunk when the next rune will not fit.
			for cut > 0 && !utf8.RuneStart(data[cut]) {
				cut--
			}
		}
		w.text = append(w.text, data[:cut]...)
		data = data[cut:]
		if len(data) > 0 || len(w.text) == progressChunkBytes {
			w.flush()
		}
	}
}

func (w *progressWriter) flush() {
	if len(w.text) > 0 {
		w.progress.sink(w.stream, string(w.text))
		w.text = w.text[:0]
	}
}

func (p *commandProgress) run() {
	ticker := time.NewTicker(progressInterval)
	defer ticker.Stop()
	defer close(p.done)
	for {
		select {
		case <-ticker.C:
			p.mu.Lock()
			p.stdout.flush()
			p.stderr.flush()
			p.mu.Unlock()
		case <-p.stop:
			return
		}
	}
}

func (p *commandProgress) close() {
	close(p.stop)
	<-p.done
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, w := range []*progressWriter{&p.stdout, &p.stderr} {
		// Match the replacement character emitted for each malformed byte.
		for range w.partial {
			w.appendValid([]byte("\uFFFD"))
		}
		w.partial = nil
		w.flush()
	}
}
