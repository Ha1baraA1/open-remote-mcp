//go:build linux || windows || darwin

package search

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"unicode/utf8"

	"github.com/Ha1baraA1/open-remote-mcp/internal/executor/fspolicy"
	"github.com/Ha1baraA1/open-remote-mcp/internal/hostfs"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
)

type searchReader struct {
	path      fspolicy.Path
	file      *os.File
	ver       hostfs.FileVersion
	reader    *bufio.Reader
	line      int
	lastMatch int
	bytesRead int64
	window    previewWindow
}

const (
	maxPreviewRunes = 500
	maxPreviewBytes = (maxPreviewRunes + 1) * utf8.UTFMax
)

type previewLine struct {
	raw     []byte
	total   int
	matched bool
}

// Both engines retain bounded prefixes and format only lines in a returned window.
type previewWindow [2*MaxContextLines + 1]previewLine

func (w *previewWindow) at(number int) *previewLine {
	return &w[number%len(w)]
}

func (w *previewWindow) match(path string, number, last, contextLines int) (ContentMatch, bool, error) {
	match := ContentMatch{Path: path, Line: number}
	truncated := false
	for i := max(1, number-contextLines); i <= last; i++ {
		line := w.at(i)
		text, cut, err := formatSearchPreview(line.raw, line.total)
		if err != nil {
			return ContentMatch{}, false, err
		}
		truncated = truncated || cut
		switch {
		case i < number:
			match.Before = append(match.Before, text)
		case i == number:
			match.Text = text
		default:
			match.After = append(match.After, text)
		}
	}
	return match, truncated, nil
}

func (r *searchReader) close() {
	if r.file != nil {
		r.file.Close()
	}
}

// skipToLine counts complete lines in buffered blocks while leaving the
// requested line unread. The preview still comes from the checked file handle.
func (r *searchReader) skipToLine(ctx context.Context, number int) error {
	partial := false
	for r.line < number-1 {
		if err := ctx.Err(); err != nil {
			return err
		}
		// Reuse bytes read ahead by the previous preview before refilling.
		if _, readErr := r.reader.Peek(1); readErr != nil {
			if errors.Is(readErr, io.EOF) {
				if partial {
					r.line++
				}
				return os.ErrNotExist
			}
			return readErr
		}
		chunk, _ := r.reader.Peek(r.reader.Buffered())
		lines := bytes.Count(chunk, []byte{'\n'})
		needed := number - 1 - r.line
		consumed := len(chunk)
		if lines >= needed {
			position := -1
			for range needed {
				position += 1 + bytes.IndexByte(chunk[position+1:], '\n')
			}
			consumed = position + 1
			lines = needed
		}
		if _, err := r.reader.Discard(consumed); err != nil {
			return err
		}
		r.bytesRead += int64(consumed)
		if r.bytesRead > maxReadBytes {
			return fmt.Errorf("file exceeds %d byte scan limit", maxReadBytes)
		}
		r.line += lines
		partial = chunk[consumed-1] != '\n'
	}
	return nil
}

// rg's text can race with a symlink or hardlink replacement. Use only its path
// and line number, then read again through policy's no-follow handles.
func (e *Engine) searchPreview(ctx context.Context, state *searchReader, name string, number, contextLines int) (ContentMatch, bool, error) {
	if state.file == nil || state.path.Display != name || number <= state.lastMatch {
		p, f, meta, err := e.openFile(name)
		if err != nil {
			return ContentMatch{}, false, err
		}
		if meta.Size > maxReadBytes {
			_ = f.Close()
			return ContentMatch{}, false, fmt.Errorf("file exceeds %d byte scan limit", maxReadBytes)
		}
		ver, err := hostfs.CaptureVersion(f)
		if err != nil {
			_ = f.Close()
			return ContentMatch{}, false, err
		}
		if state.file == nil || state.path.Display != p.Display || !state.ver.Equal(ver) || number <= state.lastMatch {
			state.close()
			*state = searchReader{path: p, file: f, ver: ver, reader: bufio.NewReaderSize(io.LimitReader(f, maxReadBytes+1), 8192)}
		} else {
			_ = f.Close()
		}
	}
	state.lastMatch = number
	if err := state.skipToLine(ctx, max(1, number-contextLines)); err != nil {
		return ContentMatch{}, false, err
	}
	for state.line < number+contextLines {
		err := state.readLine(ctx)
		if errors.Is(err, io.EOF) {
			if state.line < number {
				return ContentMatch{}, false, os.ErrNotExist
			}
			break
		}
		if err != nil {
			return ContentMatch{}, false, err
		}
	}
	match, truncated, err := state.window.match(state.path.Display, number, state.line, contextLines)
	if err != nil {
		return ContentMatch{}, false, err
	}
	// Protected paths can be retargeted independently of this file's inode.
	if err := checkSearchFileCurrent(e, state.path, state.file); err != nil {
		return ContentMatch{}, false, err
	}
	return match, truncated, nil
}

func (r *searchReader) readLine(ctx context.Context) error {
	line := r.window.at(r.line + 1)
	line.raw, line.total = line.raw[:0], 0
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		fragment, err := r.reader.ReadSlice('\n')
		r.bytesRead += int64(len(fragment))
		if r.bytesRead > maxReadBytes {
			return fmt.Errorf("file exceeds %d byte scan limit", maxReadBytes)
		}
		line.total += len(fragment)
		line.raw = append(line.raw, fragment[:min(len(fragment), maxPreviewBytes-len(line.raw))]...)
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if err != nil && (!errors.Is(err, io.EOF) || line.total == 0) {
			return err
		}
		r.line++
		return nil
	}
}

func formatSearchPreview(raw []byte, total int) (string, bool, error) {
	preview := raw[:min(len(raw), maxPreviewBytes)]
	truncated := total > len(preview)
	if truncated {
		// Only a byte limit can split a valid rune. A line ending cannot.
		preview = preview[:len(preview)-limits.TrailingIncompleteUTF8(preview)]
	} else {
		preview = bytes.TrimSuffix(bytes.TrimSuffix(preview, []byte("\n")), []byte("\r"))
	}
	if !limits.ValidTextBytes(preview) {
		return "", false, errors.New("binary or invalid UTF-8 matching line")
	}
	text := string(preview)
	if len(text) > maxPreviewRunes {
		remaining := maxPreviewRunes
		for i := range text {
			if remaining == 0 {
				return text[:i], true, nil
			}
			remaining--
		}
	}
	return text, truncated, nil
}

const searchReaderCacheSlots = 8

type searchReaderCache struct {
	entries []*searchReader // most recently used at index 0
}

func (c *searchReaderCache) get(name string) *searchReader {
	index := len(c.entries)
	for i, entry := range c.entries {
		if entry.file == nil {
			index = i
		} else if entry.path.Display == name {
			index = i
			break
		}
	}
	if index == searchReaderCacheSlots {
		index--
		c.entries[index].close()
		*c.entries[index] = searchReader{}
	} else if index == len(c.entries) {
		c.entries = append(c.entries, &searchReader{})
	}
	entry := c.entries[index]
	copy(c.entries[1:index+1], c.entries[:index])
	c.entries[0] = entry
	return entry
}

func (c *searchReaderCache) close() {
	for _, entry := range c.entries {
		entry.close()
	}
	c.entries = nil
}
