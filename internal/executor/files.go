//go:build linux || windows || darwin

package executor

import (
	"bytes"
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/executor/fspolicy"
	"github.com/Ha1baraA1/open-remote-mcp/internal/hostfs"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
	"github.com/Ha1baraA1/open-remote-mcp/internal/strictjson"
)

const maxWriteBytes = limits.TextWriteBytes
const maxReadBytes = limits.TextReadBytes
const maxOutputBytes = limits.TextOutputBytes
const maxDiffBytes = 32 << 10
const maxFileEdits = 32
const maxEditMatchLines = 5
const lineNumberSeparator = "│"

type fileContextReader struct {
	ctx context.Context
	src io.Reader
}

func (r fileContextReader) Read(buf []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.src.Read(buf)
}

var (
	errBinaryText            = errors.New("binary or invalid UTF-8 file is not permitted")
	errBinaryFile            = errors.New("binary file is not permitted")
	errInvalidUTF8Text       = errors.New("invalid UTF-8 or control characters in file; retry with allow_lossy=true for lossy text reading")
	errFileChanged           = errors.New("file changed or is missing. Read and compare the current file before preparing another change")
	errFileExists            = errors.New("file already exists. Read and compare it before preparing another change")
	errFilePublishedUnsynced = errors.New("file was published but syncing its directory failed. Durability is unconfirmed. Check the file before any further write")
)

func readText(ctx context.Context, src io.Reader, size, limit int64) ([]byte, error) {
	if size > limit {
		return nil, fmt.Errorf("file exceeds %d byte scan limit", limit)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// Probe one byte past the expected end to detect growth as well as shrinkage.
	content := make([]byte, size+1)
	n, err := io.ReadFull(fileContextReader{ctx, src}, content)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, err
	}
	if int64(n) > limit {
		return nil, fmt.Errorf("file exceeds %d byte scan limit", limit)
	}
	if int64(n) != size {
		return nil, fmt.Errorf("file changed during read: %w", errFileChanged)
	}
	if !limits.ValidTextBytes(content[:n]) {
		return nil, errBinaryText
	}
	return content[:n], ctx.Err()
}

// Replacements validate the entire stream. A range read stops parsing when
// visit returns false, but a lossless read still hashes the remaining bytes.
func scanText(ctx context.Context, f *os.File, version hostfs.FileVersion, mac hash.Hash, allowLossy bool, visit func([]byte) bool) error {
	if version.Size > maxReadBytes {
		return fmt.Errorf("file exceeds %d byte scan limit", maxReadBytes)
	}
	reader := io.LimitedReader{R: f, N: maxReadBytes + 1}
	var buf [32 << 10]byte
	carry := 0
scan:
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, err := reader.Read(buf[carry:])
		if reader.N == 0 {
			return fmt.Errorf("file exceeds %d byte scan limit", maxReadBytes)
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		if mac != nil {
			mac.Write(buf[carry : carry+n])
		}
		chunk := buf[:carry+n]
		end := len(chunk)
		if err == nil {
			end -= limits.TrailingIncompleteUTF8(chunk)
		}
		if visit == nil {
			if !limits.ValidTextBytes(chunk[:end]) {
				return errBinaryText
			}
		} else {
			for fragment := range bytes.Lines(chunk[:end]) {
				if bytes.IndexByte(fragment, 0) >= 0 {
					return errBinaryFile
				}
				if !allowLossy && !limits.ValidTextBytes(fragment) {
					// Classify binary files whose NUL appears later in the already-read
					// chunk (e.g. PNG headers) without suggesting allow_lossy=true.
					if bytes.IndexByte(chunk[:end], 0) >= 0 {
						return errBinaryFile
					}
					return errInvalidUTF8Text
				}
				if !visit(fragment) {
					if mac == nil {
						return ctx.Err()
					}
					if _, err := io.CopyBuffer(mac, fileContextReader{ctx, &reader}, buf[:]); err != nil {
						return err
					}
					break scan
				}
			}
		}
		if errors.Is(err, io.EOF) {
			break
		}
		carry = copy(buf[:], chunk[end:])
	}
	// Verify bytes at EOF before issuing a revision. Replacements also recheck at publication.
	if reader.N == 0 {
		return fmt.Errorf("file exceeds %d byte scan limit", maxReadBytes)
	}
	current, err := hostfs.CaptureVersion(f)
	if err != nil {
		return err
	}
	if maxReadBytes+1-reader.N != version.Size || !current.Equal(version) {
		if visit == nil {
			return errFileChanged
		}
		return errors.New("file changed during read")
	}
	return ctx.Err()
}

func (s *snapshot) readFile(ctx context.Context, raw json.RawMessage) (any, bool, error) {
	var a struct {
		Path              string      `json:"path"`
		Start             optionalInt `json:"start_line"`
		End               optionalInt `json:"end_line"`
		Tail              optionalInt `json:"tail_lines"`
		IncludeTotalLines bool        `json:"include_total_lines"`
		LineNumbers       bool        `json:"line_numbers"`
		AllowLossy        bool        `json:"allow_lossy"`
	}
	if err := strictjson.DecodeBytes(raw, &a, strictjson.Options{RejectNullFields: []string{"include_total_lines", "line_numbers", "allow_lossy"}}); err != nil {
		return nil, false, fmt.Errorf("invalid arguments: %w", err)
	}
	start, end := 1, a.End.value
	if a.Tail.present {
		if a.Start.present || a.End.present {
			return nil, false, errors.New("tail_lines cannot be combined with start_line or end_line")
		}
		if a.Tail.value < 1 || a.Tail.value > limits.MaxReadLines {
			return nil, false, fmt.Errorf("tail_lines must be between 1 and %d", limits.MaxReadLines)
		}
	} else {
		if a.Start.present {
			start = a.Start.value
		}
		if start < 1 || start > 1000000 {
			return nil, false, errors.New("start_line must be between 1 and 1000000")
		}
		if !a.End.present {
			end = start + limits.DefaultReadLines - 1
		} else if end < 1 || end > 1000000 {
			return nil, false, errors.New("end_line must be between 1 and 1000000")
		}
		if end < start {
			return nil, false, errors.New("end_line must be greater than or equal to start_line")
		}
		if end-start >= limits.MaxReadLines {
			return nil, false, fmt.Errorf("line range must contain at most %d lines", limits.MaxReadLines)
		}
	}
	p, f, _, err := s.openRead(a.Path, false)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	version, err := hostfs.CaptureVersion(f)
	if err != nil {
		return nil, false, err
	}
	if version.Nlink != 1 {
		return nil, false, hostfs.ErrHardLink
	}
	var mac hash.Hash
	if !a.AllowLossy {
		mac = newFileMAC(ctx, p, version.ID)
	}
	var result strings.Builder
	line, last, total := 1, 0, 0
	truncated := false
	atLineStart := true
	firstLossyAt := -1
	writeFragment := func(lineNum int, lineStart bool, fragment []byte) {
		remaining := maxOutputBytes - result.Len()
		prefix := ""
		if a.LineNumbers && lineStart {
			prefix = strconv.Itoa(lineNum) + lineNumberSeparator
		}
		bodyBudget := remaining - len(prefix)
		if bodyBudget <= 0 {
			truncated = true
			return
		}
		var text string
		lossyOffset := -1
		if a.AllowLossy {
			text, lossyOffset = limits.SanitizeLossyTextBytes(fragment)
		} else {
			text = string(fragment)
		}
		if len(text) > bodyBudget {
			if chunk := limits.TruncateUTF8(text, bodyBudget); chunk != "" {
				if lossyOffset >= 0 && lossyOffset < len(chunk) && firstLossyAt < 0 {
					firstLossyAt = result.Len() + len(prefix) + lossyOffset
				}
				result.WriteString(prefix)
				result.WriteString(chunk)
				last = lineNum
				atLineStart = false
			}
			truncated = true
			return
		}
		if lossyOffset >= 0 && firstLossyAt < 0 {
			firstLossyAt = result.Len() + len(prefix) + lossyOffset
		}
		result.WriteString(prefix)
		result.WriteString(text)
		last = lineNum
		atLineStart = false
	}
	if a.Tail.present {
		tailCap := a.Tail.value
		ring := make([][]byte, 0, min(tailCap, 256))
		ringHead, curSlot := 0, -1
		err = scanText(ctx, f, version, mac, a.AllowLossy, func(fragment []byte) bool {
			total = line
			if atLineStart {
				if len(ring) < tailCap {
					curSlot = len(ring)
					ring = append(ring, nil)
				} else {
					curSlot = ringHead
					ringHead = (ringHead + 1) % tailCap
					if cap(ring[curSlot]) > 64<<10 && len(fragment) <= 64<<10 {
						ring[curSlot] = nil
					} else {
						ring[curSlot] = ring[curSlot][:0]
					}
				}
				atLineStart = false
			}
			if len(ring[curSlot]) <= maxOutputBytes {
				ring[curSlot] = append(ring[curSlot], fragment...)
			}
			if fragment[len(fragment)-1] == '\n' {
				line++
				atLineStart = true
			}
			return true
		})
		if err != nil {
			return nil, false, err
		}
		if len(ring) > 0 {
			start = total - len(ring) + 1
			for i := range len(ring) {
				writeFragment(start+i, true, ring[(ringHead+i)%len(ring)])
				if truncated {
					break
				}
			}
		}
	} else {
		err = scanText(ctx, f, version, mac, a.AllowLossy, func(fragment []byte) bool {
			// Count only lines with a fragment, including an unterminated final line.
			total = line
			if line > end {
				truncated = true
			}
			if !truncated && line >= start {
				writeFragment(line, atLineStart, fragment)
			}
			if fragment[len(fragment)-1] == '\n' {
				line++
				atLineStart = true
			}
			return !truncated || a.IncludeTotalLines
		})
		if err != nil {
			return nil, false, err
		}
	}
	contentStr := result.String()
	value := map[string]any{"path": p.Display, "content": "", "start_line": start, "end_line": last, "truncated": truncated, "file_bytes": version.Size}
	if !truncated || a.IncludeTotalLines || a.Tail.present {
		value["total_lines"] = total
	}
	if firstLossyAt >= 0 {
		value["lossy"] = true
	}
	// Leave room for the tunnel envelope after JSON escaping, which can expand
	// characters such as '<' by several bytes.
	emptyEncoded, _ := json.Marshal(value)
	budget := maxOutputBytes - len(emptyEncoded) + 2
	content, encodedSize := limits.JSONEscapedStringPrefix(contentStr, budget)
	if len(emptyEncoded) > maxOutputBytes || len(content) < len(contentStr) {
		if !truncated {
			// "true" is one byte shorter than "false" in the encoded result.
			budget++
			content, encodedSize = limits.JSONEscapedStringPrefix(contentStr, budget)
		}
		if a.LineNumbers && content != "" && !strings.HasSuffix(content, "\n") {
			// Drop a dangling line-number prefix that has no body bytes left after JSON truncation.
			cut := strings.LastIndexByte(content, '\n')
			lastLine := start + strings.Count(content, "\n")
			if len(content)-(cut+1) <= len(strconv.Itoa(lastLine))+len(lineNumberSeparator) {
				content = content[:cut+1]
			}
		}
		truncated = true
		if content == "" {
			value["end_line"] = 0
		} else {
			value["end_line"] = start + strings.Count(strings.TrimSuffix(content, "\n"), "\n")
		}
	}
	if firstLossyAt >= 0 && firstLossyAt >= len(content) {
		delete(value, "lossy")
	}
	value["content"] = content
	value["truncated"] = truncated
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	// The version is optional metadata and cannot displace any page content.
	if mac != nil {
		revision := encodeFileRevision(mac)
		if encodedSize+len(`,"file_revision":""`)+len(revision) <= budget {
			value["file_revision"] = revision
		}
	}
	return value, truncated, nil
}

var writeFileModes = map[string]os.FileMode{"0600": 0600, "0644": 0644, "0700": 0700, "0755": 0755}

func (s *snapshot) writeFile(ctx context.Context, raw json.RawMessage) (_ any, resultErr error) {
	var a struct {
		Path       string        `json:"path"`
		Content    *string       `json:"content"`
		Mode       *string       `json:"mode"`
		IfAbsent   *bool         `json:"if_absent"`
		IfRevision *fileRevision `json:"if_revision"`
	}
	if err := strictjson.DecodeBytes(raw, &a, strictjson.Options{RequireExactFieldNames: true, RejectNullValues: true}); err != nil {
		return nil, fmt.Errorf("invalid arguments: %w", err)
	}
	if (a.IfAbsent == nil) == (a.IfRevision == nil) || (a.IfAbsent != nil && !*a.IfAbsent) {
		return nil, errors.New("supply exactly one of if_absent=true or if_revision")
	}
	var mode os.FileMode
	if a.Mode != nil {
		if runtime.GOOS == "windows" {
			return nil, errors.New("mode is unsupported on Windows")
		}
		mode = writeFileModes[*a.Mode]
		if mode == 0 {
			return nil, errors.New("mode must be one of 0600, 0644, 0700 or 0755")
		}
	}
	if a.Content == nil {
		return nil, errors.New("content is required")
	}
	if len(*a.Content) > maxWriteBytes {
		return nil, fmt.Errorf("content exceeds %d MiB", maxWriteBytes>>20)
	}
	if !limits.ValidText(*a.Content) {
		return nil, errors.New("content must be UTF-8 text without binary control characters")
	}
	p, err := s.policy.Resolve(a.Path)
	if err != nil {
		return nil, err
	}
	if err := s.policy.CheckPrefix(p, true); err != nil {
		return nil, err
	}
	unlock, err := mutations.lock(ctx, p.Abs())
	if err != nil {
		return nil, err
	}
	defer unlock()
	var createdParents []string
	defer func() {
		if resultErr != nil {
			resultErr = writeFileError{cause: resultErr, createdParents: createdParents}
		}
	}()
	if a.IfAbsent != nil {
		createdParents, err = s.policy.EnsureParents(ctx, p)
		if err != nil {
			return nil, err
		}
	}
	parent, name, err := s.policy.Parent(p)
	if err != nil {
		if a.IfRevision != nil {
			return nil, mutationOpenError(err)
		}
		return nil, err
	}
	defer parent.Close()
	var previous *hostfs.FileVersion
	if a.IfAbsent != nil {
		// Check existing entries without requiring content access. The final rename still forbids replacement.
		entry, meta, final, err := parent.OpenEntryNoFollow(name)
		if err == nil {
			if err := errors.Join(s.policy.CheckOpened(p, meta, final, true), entry.Close()); err != nil {
				return nil, err
			}
			return nil, errFileExists
		}
		if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	} else {
		f, ver, err := s.openMutationFile(parent, name, p)
		if err != nil {
			return nil, mutationOpenError(err)
		}
		mac := newFileMAC(ctx, p, ver.ID)
		// An explicit mode describes the version the caller read, not a replacement object.
		err = scanText(ctx, f, ver, mac, false, nil)
		if err == nil && !hmac.Equal(a.IfRevision[:], mac.Sum(nil)) {
			err = errFileChanged
		}
		if err == nil && mode != 0 {
			err = hostfs.CheckWriteMode(f, ver, mode)
		}
		if err := errors.Join(err, f.Close()); err != nil {
			return nil, err
		}
		previous = &ver
	}
	revision, err := s.atomicReplace(ctx, p, parent, name, strings.NewReader(*a.Content), previous, mode)
	if err != nil {
		return nil, err
	}
	return map[string]any{"path": p.Display, "bytes_written": len(*a.Content), "created": previous == nil, "file_revision": revision}, nil
}

// A revision requires a regular file at the same path. Preserve policy and I/O errors.
func mutationOpenError(err error) error {
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, hostfs.ErrNotRegular) || errors.Is(err, hostfs.ErrNotDir) {
		return errFileChanged
	}
	return err
}

type writeFileError struct {
	cause          error
	createdParents []string
}

func (e writeFileError) Error() string {
	message := fileErrorWithoutHostPaths(e.cause)
	if len(e.createdParents) != 0 {
		message += fmt.Sprintf(" (created parent directories left in place, request paths %q)", e.createdParents)
	}
	return message
}

func (e writeFileError) Unwrap() error { return e.cause }

// Keep error context while removing the paths carried by filesystem errors.
func fileErrorWithoutHostPaths(err error) string {
	switch detail := err.(type) {
	case *os.PathError:
		return detail.Op + ": " + fileErrorWithoutHostPaths(detail.Err)
	case *os.LinkError:
		return detail.Op + ": " + fileErrorWithoutHostPaths(detail.Err)
	case interface{ Unwrap() []error }:
		causes := detail.Unwrap()
		messages := make([]string, 0, len(causes))
		for _, cause := range causes {
			messages = append(messages, fileErrorWithoutHostPaths(cause))
		}
		return strings.Join(messages, "\n")
	default:
		message := err.Error()
		if cause := errors.Unwrap(err); cause != nil {
			message = strings.ReplaceAll(message, cause.Error(), fileErrorWithoutHostPaths(cause))
		}
		return message
	}
}

type editMatchLines struct {
	Start int `json:"start_line"`
	End   int `json:"end_line"`
}

type editMatchError struct {
	Message        string           `json:"error"`
	Count          int              `json:"match_count"`
	Lines          []editMatchLines `json:"lines"`
	Hint           string           `json:"hint,omitempty"`
	FileLineEnding string           `json:"file_line_ending,omitempty"`
	HintLines      []editMatchLines `json:"hint_lines,omitempty"`
	AnchorLines    []int            `json:"anchor_lines,omitempty"`
}

func (e *editMatchError) Error() string { return e.Message }

func uniqueEditOffset(ctx context.Context, content, old []byte, index int, batch bool) (int, error) {
	// Single edits count non-overlapping matches. Batches reject even overlapping candidates.
	step := len(old)
	if batch {
		step = 1
	}
	var offsets [maxEditMatchLines]int
	count, gap := 0, 0
	for start := bytes.Index(content, old); start >= 0; {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		if count < len(offsets) {
			offsets[count] = start
		}
		count++
		if count == len(offsets) && step == len(old) {
			count += bytes.Count(content[start+step:], old)
			break
		}
		// Two consecutive overlapping matches define a period. Verify only the new suffix while the run continues.
		end := start + len(old)
		if gap > 0 && gap < len(old) && end+gap <= len(content) && bytes.Equal(content[end-gap:end], content[end:end+gap]) {
			start += gap
			continue
		}
		next := bytes.Index(content[start+step:], old)
		if next < 0 {
			break
		}
		gap = step + next
		start += gap
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if count == 1 {
		return offsets[0], nil
	}
	mismatch := &editMatchError{
		Message: fmt.Sprintf("edit %d: old_text must match exactly once", index),
		Count:   count,
		Lines:   editLineRanges(content, old, offsets[:min(count, len(offsets))]),
	}
	if count == 0 {
		mismatch.addMissingHint(content, old, batch)
		if err := ctx.Err(); err != nil {
			return 0, err
		}
	}
	return 0, mismatch
}

func editLineRanges(content, old []byte, offsets []int) []editMatchLines {
	lines := make([]editMatchLines, len(offsets))
	// A trailing newline belongs to the last matched line.
	height := bytes.Count(old[:len(old)-1], []byte{'\n'})
	line, cursor := 1, 0
	for i := range lines {
		start := offsets[i]
		line += bytes.Count(content[cursor:start], []byte{'\n'})
		lines[i] = editMatchLines{Start: line, End: line + height}
		cursor = start
	}
	return lines
}

func editHintRanges(content, old []byte, batch bool) []editMatchLines {
	if len(old) == 0 {
		return nil
	}
	step := len(old)
	if batch {
		step = 1
	}
	var offsets []int
	for pos := 0; len(offsets) < maxEditMatchLines; {
		next := bytes.Index(content[pos:], old)
		if next < 0 {
			break
		}
		offsets = append(offsets, pos+next)
		pos += next + step
	}
	return editLineRanges(content, old, offsets)
}

func trimEditLineEnds(text []byte) []byte {
	out := text[:0]
	for line := range bytes.Lines(text) {
		body, newline := bytes.CutSuffix(line, []byte{'\n'})
		out = append(out, bytes.TrimRight(body, " \t")...)
		if newline {
			out = append(out, '\n')
		}
	}
	return out
}

func (e *editMatchError) addMissingHint(content, old []byte, batch bool) {
	// ReplaceAll returns copies, so trimming in place never changes the input used for exact matching.
	file := bytes.ReplaceAll(content, []byte("\r\n"), []byte{'\n'})
	needle := bytes.ReplaceAll(old, []byte("\r\n"), []byte{'\n'})
	if len(file) != len(content) || len(needle) != len(old) {
		if lines := editHintRanges(file, needle, batch); len(lines) != 0 {
			e.Hint, e.HintLines = "line_ending_mismatch", lines
			// A CRLF-only request can only fail on a bare LF, even in a mixed file.
			allCRLF := len(old)-len(needle) == bytes.Count(needle, []byte{'\n'})
			e.FileLineEnding = "lf"
			if len(file) != len(content) && !allCRLF {
				e.FileLineEnding = "crlf"
			}
			return
		}
	}
	file, needle = trimEditLineEnds(file), trimEditLineEnds(needle)
	if lines := editHintRanges(file, needle, batch); len(lines) != 0 {
		e.Hint, e.HintLines = "trailing_whitespace_mismatch", lines
		return
	}
	if !bytes.Contains(old[:len(old)-1], []byte{'\n'}) {
		return
	}
	var anchor []byte
	for line := range bytes.Lines(needle) {
		if trimmed := bytes.TrimSpace(line); len(trimmed) > len(anchor) {
			anchor = trimmed
		}
	}
	if len(anchor) < 8 {
		return
	}
	n := 0
	for line := range bytes.Lines(file) {
		n++
		if bytes.Equal(bytes.TrimSpace(line), anchor) {
			e.Hint = "anchor_line_match"
			e.AnchorLines = append(e.AnchorLines, n)
			if len(e.AnchorLines) == maxEditMatchLines {
				break
			}
		}
	}
}

func trimLineEnding(line []byte) []byte {
	line = bytes.TrimSuffix(line, []byte{'\n'})
	return bytes.TrimSuffix(line, []byte{'\r'})
}

func resolveAnchoredLineRange(ctx context.Context, content []byte, index, startLine, endLine int, startPrefix, endPrefix, newText string) (int, int, string, error) {
	offset, lineNum := 0, 0
	spanStart, spanEnd := -1, -1
	var startRaw, endRaw []byte
	for rawLine := range bytes.Lines(content) {
		if lineNum&1023 == 0 {
			if err := ctx.Err(); err != nil {
				return 0, 0, "", err
			}
		}
		lineNum++
		if lineNum == startLine {
			spanStart = offset
			startRaw = rawLine
		}
		offset += len(rawLine)
		if lineNum == endLine {
			spanEnd = offset
			endRaw = rawLine
			break
		}
	}
	if spanEnd < 0 {
		return 0, 0, "", fmt.Errorf("edit %d: line range %d..%d exceeds file length (%d lines)", index, startLine, endLine, lineNum)
	}
	if !bytes.HasPrefix(trimLineEnding(startRaw), []byte(startPrefix)) {
		return 0, 0, "", fmt.Errorf("edit %d: line %d does not match expected_start_prefix", index, startLine)
	}
	if !bytes.HasPrefix(trimLineEnding(endRaw), []byte(endPrefix)) {
		return 0, 0, "", fmt.Errorf("edit %d: line %d does not match expected_end_prefix", index, endLine)
	}
	if newText != "" && !strings.HasSuffix(newText, "\n") {
		if bytes.HasSuffix(endRaw, []byte("\r\n")) {
			newText += "\r\n"
		} else if bytes.HasSuffix(endRaw, []byte{'\n'}) {
			newText += "\n"
		}
	}
	return spanStart, spanEnd, newText, nil
}

func (s *snapshot) editFile(ctx context.Context, raw json.RawMessage) (any, bool, error) {
	type edit struct {
		Old                 *string     `json:"old_text"`
		New                 *string     `json:"new_text"`
		StartLine           optionalInt `json:"start_line"`
		EndLine             optionalInt `json:"end_line"`
		ExpectedStartPrefix *string     `json:"expected_start_prefix"`
		ExpectedEndPrefix   *string     `json:"expected_end_prefix"`
	}
	var a struct {
		Path       string        `json:"path"`
		IfRevision *fileRevision `json:"if_revision"`
		edit
		Edits []edit `json:"edits"`
	}
	if err := strictjson.DecodeBytes(raw, &a, strictjson.Options{
		RequireExactFieldNames: true,
		RejectNullValues:       true,
	}); err != nil {
		return nil, false, fmt.Errorf("invalid arguments: %w", err)
	}
	if a.IfRevision == nil {
		return nil, false, errors.New("if_revision is required")
	}
	hasSingle := a.Old != nil || a.New != nil || a.StartLine.present || a.EndLine.present || a.ExpectedStartPrefix != nil || a.ExpectedEndPrefix != nil
	edits := a.Edits
	if edits == nil {
		edits = []edit{a.edit}
	} else if hasSingle {
		return nil, false, errors.New("edits cannot be combined with top-level edit fields")
	} else if len(edits) == 0 || len(edits) > maxFileEdits {
		return nil, false, fmt.Errorf("edits must contain 1 to %d replacements", maxFileEdits)
	}
	for i, item := range edits {
		if item.New == nil {
			return nil, false, fmt.Errorf("edit %d: new_text is required", i+1)
		}
		if !limits.ValidText(*item.New) {
			return nil, false, fmt.Errorf("edit %d: text must be UTF-8 without binary control characters", i+1)
		}
		hasRange := item.StartLine.present || item.EndLine.present || item.ExpectedStartPrefix != nil || item.ExpectedEndPrefix != nil
		if item.Old != nil && hasRange {
			return nil, false, fmt.Errorf("edit %d: old_text cannot be combined with line-range fields", i+1)
		}
		if !hasRange {
			if item.Old == nil || *item.Old == "" {
				return nil, false, fmt.Errorf("edit %d: old_text must be nonempty and new_text is required", i+1)
			}
			if !limits.ValidText(*item.Old) {
				return nil, false, fmt.Errorf("edit %d: text must be UTF-8 without binary control characters", i+1)
			}
			continue
		}
		if !item.StartLine.present || !item.EndLine.present || item.ExpectedStartPrefix == nil || item.ExpectedEndPrefix == nil {
			return nil, false, fmt.Errorf("edit %d: line-range mode requires start_line, end_line, expected_start_prefix and expected_end_prefix", i+1)
		}
		if item.StartLine.value < 1 || item.StartLine.value > maxWriteBytes || item.EndLine.value < 1 || item.EndLine.value > maxWriteBytes {
			return nil, false, fmt.Errorf("edit %d: line numbers must be between 1 and %d", i+1, maxWriteBytes)
		}
		if item.EndLine.value < item.StartLine.value {
			return nil, false, fmt.Errorf("edit %d: end_line must be greater than or equal to start_line", i+1)
		}
		if *item.ExpectedStartPrefix == "" || *item.ExpectedEndPrefix == "" {
			return nil, false, fmt.Errorf("edit %d: expected_start_prefix and expected_end_prefix must be nonempty", i+1)
		}
		if !limits.ValidText(*item.ExpectedStartPrefix) || !limits.ValidText(*item.ExpectedEndPrefix) {
			return nil, false, fmt.Errorf("edit %d: text must be UTF-8 without binary control characters", i+1)
		}
		if strings.ContainsAny(*item.ExpectedStartPrefix, "\r\n") || strings.ContainsAny(*item.ExpectedEndPrefix, "\r\n") {
			return nil, false, fmt.Errorf("edit %d: expected_start_prefix and expected_end_prefix must not contain line breaks", i+1)
		}
	}
	p, err := s.policy.Resolve(a.Path)
	if err != nil {
		return nil, false, err
	}
	if err := s.policy.CheckPrefix(p, true); err != nil {
		return nil, false, err
	}
	unlock, err := mutations.lock(ctx, p.Abs())
	if err != nil {
		return nil, false, err
	}
	defer unlock()
	parent, name, err := s.policy.Parent(p)
	if err != nil {
		return nil, false, mutationOpenError(err)
	}
	defer parent.Close()
	f, ver, err := s.openMutationFile(parent, name, p)
	if err != nil {
		return nil, false, mutationOpenError(err)
	}
	b, readErr := readText(ctx, f, ver.Size, maxWriteBytes)
	if err := errors.Join(readErr, f.Close()); err != nil {
		return nil, false, err
	}
	mac := newFileMAC(ctx, p, ver.ID)
	mac.Write(b)
	if !hmac.Equal(a.IfRevision[:], mac.Sum(nil)) {
		return nil, false, errFileChanged
	}
	type match struct {
		start, end  int
		replacement string
	}
	matches := make([]match, len(edits))
	newLen := len(b)
	for i, item := range edits {
		if item.Old != nil {
			old := []byte(*item.Old)
			start, err := uniqueEditOffset(ctx, b, old, i+1, a.Edits != nil)
			if err != nil {
				return nil, false, err
			}
			matches[i] = match{start, start + len(old), *item.New}
			newLen += len(*item.New) - len(old)
			continue
		}
		start, end, replacement, err := resolveAnchoredLineRange(
			ctx, b, i+1, item.StartLine.value, item.EndLine.value,
			*item.ExpectedStartPrefix, *item.ExpectedEndPrefix, *item.New,
		)
		if err != nil {
			return nil, false, err
		}
		matches[i] = match{start, end, replacement}
		newLen += len(replacement) - (end - start)
	}
	slices.SortFunc(matches, func(a, b match) int { return cmp.Compare(a.start, b.start) })
	for i := 1; i < len(matches); i++ {
		if matches[i].start < matches[i-1].end {
			return nil, false, errors.New("edit matches overlap in the original file")
		}
	}
	if newLen > maxWriteBytes {
		return nil, false, fmt.Errorf("edited content exceeds %d MiB", maxWriteBytes>>20)
	}
	updated := make([]byte, 0, newLen)
	var cuts []diffOffset
	cursor := 0
	for _, m := range matches {
		if bytes.Equal(b[m.start:m.end], []byte(m.replacement)) {
			continue
		}
		gap := b[cursor:m.start]
		// An unchanged newline between edits is a common line boundary in both versions.
		if n := bytes.IndexByte(gap, '\n'); cursor > 0 && n >= 0 {
			cuts = append(cuts, diffOffset{cursor + n + 1, len(updated) + n + 1})
		}
		updated = append(updated, gap...)
		updated = append(updated, m.replacement...)
		cursor = m.end
	}
	updated = append(updated, b[cursor:]...)
	diff, added, removed, truncated := compactDiff(filepath.ToSlash(p.GlobRel), b, updated, cuts)
	revision, err := s.atomicReplace(ctx, p, parent, name, bytes.NewReader(updated), &ver, 0)
	if err != nil {
		return nil, false, err
	}
	return map[string]any{"path": p.Display, "diff": diff, "lines_added": added, "lines_removed": removed, "truncated": truncated, "file_revision": revision}, truncated, nil
}

func (s *snapshot) openMutationFile(parent *hostfs.Dir, name string, p fspolicy.Path) (*os.File, hostfs.FileVersion, error) {
	file, meta, final, err := parent.OpenFileReadNoFollow(name)
	if err != nil {
		return nil, hostfs.FileVersion{}, err
	}
	if err := s.policy.CheckOpened(p, meta, final, true); err != nil {
		_ = file.Close()
		return nil, hostfs.FileVersion{}, err
	}
	version, err := hostfs.CaptureVersion(file)
	if err == nil && version.Nlink != 1 {
		err = hostfs.ErrHardLink
	}
	if err != nil {
		_ = file.Close()
		return nil, hostfs.FileVersion{}, err
	}
	return file, version, nil
}

func checkDirLocation(dir *hostfs.Dir, expected string) error {
	current, err := dir.CurrentPath()
	if err != nil {
		return err
	}
	if !hostfs.SamePath(current, expected) {
		return hostfs.ErrIdentityChanged
	}
	return nil
}

func (s *snapshot) atomicReplace(ctx context.Context, p fspolicy.Path, parent *hostfs.Dir, name string, src io.Reader, previous *hostfs.FileVersion, mode os.FileMode) (_ string, resultErr error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := checkDirLocation(parent, filepath.Dir(p.Abs())); err != nil {
		return "", err
	}
	var random [16]byte
	rand.Read(random[:])
	tmp := ".remote-mcp-" + hex.EncodeToString(random[:])
	stageSecurity := hostfs.SecDefault
	if previous != nil && runtime.GOOS == "windows" {
		stageSecurity = hostfs.SecPrivate
	}
	stage, err := parent.CreateFileNoFollow(tmp, stageSecurity, hostfs.CreateExclusive)
	if err != nil {
		return "", err
	}
	meta, err := hostfs.StatFile(stage)
	if err != nil {
		return "", errors.Join(fmt.Errorf("could not identify temporary file: %w", err), stage.Close())
	}
	published := false
	defer func() {
		if !published {
			if err := parent.DeleteVerified(tmp, meta.ID); err != nil && !errors.Is(err, os.ErrNotExist) {
				resultErr = errors.Join(resultErr, fmt.Errorf("temporary file %q in the destination directory of %q could not be removed: %w", tmp, s.policy.ErrorPath(p), err))
			}
		}
	}()
	if previous != nil {
		if err := hostfs.VerifyPersistentSecurity(stage); err != nil {
			return "", errors.Join(err, stage.Close())
		}
	}
	// Bind the result to this staged object, without reopening a possibly newer path after rename.
	mac := newFileMAC(ctx, p, meta.ID)
	written, err := io.Copy(io.MultiWriter(stage, mac), fileContextReader{ctx, src})
	if err == nil {
		err = stage.Sync()
	}
	// Keep the original fd for chmod even if the umask removed owner read access.
	var newStage *os.File
	if err == nil && previous == nil && mode != 0 {
		newStage = stage
		defer newStage.Close()
	} else if err := errors.Join(err, stage.Close()); err != nil {
		return "", err
	}
	staged, currentStage, _, err := parent.OpenEntryNoFollow(tmp)
	if err != nil {
		return "", err
	}
	if err := staged.Close(); err != nil {
		return "", err
	}
	if currentStage.ID != meta.ID || !currentStage.IsRegular || currentStage.Nlink != 1 || currentStage.Size != written {
		return "", errors.New("temporary file changed before publication")
	}
	var target *os.File
	if previous != nil {
		var current hostfs.FileVersion
		target, current, err = s.openMutationFile(parent, name, p)
		if err != nil {
			return "", fmt.Errorf("rechecking destination during write: %w", mutationOpenError(err))
		}
		defer target.Close()
		if !previous.Equal(current) {
			return "", fmt.Errorf("file changed during write: %w", errFileChanged)
		}
	}
	if err := checkDirLocation(parent, filepath.Dir(p.Abs())); err != nil {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := parent.RenameStagedFile(tmp, name, currentStage, target, newStage, mode); err != nil {
		if previous == nil {
			if errors.Is(err, os.ErrExist) {
				return "", fmt.Errorf("%w: %w", errFileExists, err)
			}
			return "", fmt.Errorf("atomic file creation failed. Check the destination before retrying: %w", err)
		}
		return "", err
	}
	published = true
	if err := s.syncDir(parent); err != nil && !errors.Is(err, hostfs.ErrDirSyncUnsupported) {
		return "", fmt.Errorf("%w: %w", errFilePublishedUnsynced, err)
	}
	return encodeFileRevision(mac), nil
}

type diffOffset struct{ old, new int }

func compactDiff(path string, before, after []byte, cuts []diffOffset) (string, int, int, bool) {
	nextLine := func(text []byte, start int) int {
		if n := bytes.IndexByte(text[start:], '\n'); n >= 0 {
			return start + n + 1
		}
		return len(text)
	}
	previousLine := func(text []byte, start, end int) int {
		if text[end-1] == '\n' {
			end--
		}
		return start + bytes.LastIndexByte(text[start:end], '\n') + 1
	}
	lineCount := func(text []byte) int {
		count := bytes.Count(text, []byte{'\n'})
		if len(text) > 0 && text[len(text)-1] != '\n' {
			count++
		}
		return count
	}
	// Trim equal lines in each block without building a line index for the whole file.
	type change struct {
		start, end       diffOffset
		oldLine, newLine int
		removed, added   int
	}
	var changes []change
	var start diffOffset
	oldLine, newLine, removed, added := 0, 0, 0, 0
	for _, cut := range append(cuts, diffOffset{len(before), len(after)}) {
		end := cut
		for start.old < end.old && start.new < end.new {
			a, b := nextLine(before, start.old), nextLine(after, start.new)
			if !bytes.Equal(before[start.old:a], after[start.new:b]) {
				break
			}
			start = diffOffset{a, b}
			oldLine++
			newLine++
		}
		suffix := 0
		for end.old > start.old && end.new > start.new {
			a, b := previousLine(before, start.old, end.old), previousLine(after, start.new, end.new)
			if !bytes.Equal(before[a:end.old], after[b:end.new]) {
				break
			}
			end = diffOffset{a, b}
			suffix++
		}
		if start != end {
			del, ins := lineCount(before[start.old:end.old]), lineCount(after[start.new:end.new])
			changes = append(changes, change{start, end, oldLine, newLine, del, ins})
			removed += del
			added += ins
			oldLine += del
			newLine += ins
		}
		oldLine += suffix
		newLine += suffix
		start = cut
	}
	if len(changes) == 0 {
		changes = append(changes, change{start: start, end: start, oldLine: oldLine, newLine: newLine})
	}
	render := func(contextLines int) (string, bool) {
		var out strings.Builder
		fmt.Fprintf(&out, "--- a/%s\n+++ b/%s\n", path, path)
		if out.Len() > maxDiffBytes {
			return "", true
		}
		emit := func(marker string, parts []byte) bool {
			for line := range bytes.Lines(parts) {
				suffix := ""
				if line[len(line)-1] != '\n' {
					suffix = "\n\\ No newline at end of file\n"
				}
				if out.Len()+len(marker)+len(line)+len(suffix) > maxDiffBytes {
					return false
				}
				out.WriteString(marker)
				out.Write(line)
				out.WriteString(suffix)
			}
			return true
		}
		pending := changes
		for len(pending) > 0 {
			n := 1
			for n < len(pending) && pending[n].oldLine-pending[n-1].oldLine-pending[n-1].removed <= 2*contextLines {
				n++
			}
			first, last := pending[0], pending[n-1]
			leading := min(first.oldLine, contextLines)
			trailing := min(oldLine-last.oldLine-last.removed, contextLines)
			header := fmt.Sprintf("@@ -%d,%d +%d,%d @@\n",
				first.oldLine-leading+1, last.oldLine+last.removed-first.oldLine+leading+trailing,
				first.newLine-leading+1, last.newLine+last.added-first.newLine+leading+trailing)
			if out.Len()+len(header) > maxDiffBytes {
				return out.String(), true
			}
			out.WriteString(header)
			left, right := first.start.old, last.end.old
			for range leading {
				left = previousLine(before, 0, left)
			}
			for range trailing {
				right = nextLine(before, right)
			}
			for _, c := range pending[:n] {
				if !emit(" ", before[left:c.start.old]) ||
					!emit("-", before[c.start.old:c.end.old]) ||
					!emit("+", after[c.start.new:c.end.new]) {
					return out.String(), true
				}
				left = c.end.old
			}
			if !emit(" ", before[left:right]) {
				return out.String(), true
			}
			pending = pending[n:]
		}
		return out.String(), false
	}
	diff, truncated := render(2)
	if truncated && (added > 0 || removed > 0) {
		// Drop unchanged context first so multi-hunk edits keep as many changed lines as possible.
		diff, truncated = render(0)
	}
	return diff, added, removed, truncated
}

func (s *snapshot) moveFile(ctx context.Context, raw json.RawMessage) (_ any, resultErr error) {
	var a struct {
		Source        string `json:"source"`
		Destination   string `json:"destination"`
		CreateParents bool   `json:"create_parents"`
	}
	if err := strictjson.DecodeBytes(raw, &a, strictjson.Options{RejectNullFields: []string{"create_parents"}}); err != nil {
		return nil, fmt.Errorf("invalid arguments: %w", err)
	}
	src, err := s.policy.Resolve(a.Source)
	if err != nil {
		return nil, err
	}
	dst, err := s.policy.Resolve(a.Destination)
	if err != nil {
		return nil, err
	}
	if err := s.policy.CheckMove(src, dst); err != nil {
		return nil, err
	}
	var createdParents []string
	defer func() {
		if resultErr != nil {
			resultErr = writeFileError{cause: resultErr, createdParents: createdParents}
		}
	}()
	unlock, err := mutations.lock(ctx, src.Abs(), dst.Abs())
	if err != nil {
		return nil, err
	}
	sp, name, err := s.policy.Parent(src)
	if err != nil {
		unlock()
		return nil, err
	}
	f, original, err := s.openMutationFile(sp, name, src)
	if errors.Is(err, hostfs.ErrNotRegular) {
		// Never wait for exclusive access while holding a shared permit or an open parent.
		_ = sp.Close()
		unlock()
		createdParents, err = s.moveDirectory(ctx, src, dst, a.CreateParents)
	} else {
		defer unlock()
		defer sp.Close()
		if err != nil {
			return nil, err
		}
		defer f.Close()
		if a.CreateParents {
			if err := checkDirLocation(sp, filepath.Dir(src.Abs())); err != nil {
				return nil, err
			}
			createdParents, err = s.policy.EnsureParents(ctx, dst)
			if err != nil {
				return nil, err
			}
		}
		err = s.moveChecked(ctx, src, dst, f, original)
	}
	if err != nil {
		return nil, err
	}
	return map[string]any{"source": src.Display, "destination": dst.Display}, nil
}

func (s *snapshot) moveDirectory(ctx context.Context, src, dst fspolicy.Path, createParents bool) ([]string, error) {
	unlock, err := mutations.lockDirectory(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	sp, name, err := s.policy.Parent(src)
	if err != nil {
		return nil, err
	}
	defer sp.Close()
	var created []string
	err = sp.RenameDirNoFollow(name, func(meta hostfs.FileMeta, final string) (*hostfs.Dir, string, error) {
		if createParents {
			if err := s.policy.CheckOpened(src, meta, final, true); err != nil {
				return nil, "", err
			}
			if err := checkDirLocation(sp, filepath.Dir(src.Abs())); err != nil {
				return nil, "", err
			}
			created, err = s.policy.EnsureParents(ctx, dst)
			if err != nil {
				return nil, "", err
			}
		}
		dp, dest, err := s.policy.Parent(dst)
		if err != nil {
			return nil, "", err
		}
		// Creating or opening destination parents can race protected link changes.
		if err := s.policy.CheckOpened(src, meta, final, true); err != nil {
			_ = dp.Close()
			return nil, "", err
		}
		if err := checkMoveParents(ctx, src, dst, sp, dp); err != nil {
			_ = dp.Close()
			return nil, "", err
		}
		return dp, dest, nil
	})
	return created, moveError(err)
}

func (s *snapshot) moveChecked(ctx context.Context, src, dst fspolicy.Path, source *os.File, original hostfs.FileVersion) error {
	sp, sourceName, err := s.policy.Parent(src)
	if err != nil {
		return err
	}
	defer sp.Close()
	dp, destinationName, err := s.policy.Parent(dst)
	if err != nil {
		return err
	}
	defer dp.Close()
	entry, current, err := s.openMutationFile(sp, sourceName, src)
	if err != nil {
		return fmt.Errorf("source changed during move: %w", err)
	}
	defer entry.Close()
	opened, err := hostfs.CaptureVersion(source)
	if err != nil {
		return fmt.Errorf("source changed during move: %w", err)
	}
	if !original.Equal(current) || !original.Equal(opened) {
		return errors.New("source changed during move")
	}
	if err := checkMoveParents(ctx, src, dst, sp, dp); err != nil {
		return err
	}
	// On Linux an external writer can still race the last name-based check.
	return moveError(sp.RenameNoFollow(sourceName, dp, destinationName, false))
}

func checkMoveParents(ctx context.Context, src, dst fspolicy.Path, sp, dp *hostfs.Dir) error {
	if err := checkDirLocation(sp, filepath.Dir(src.Abs())); err != nil {
		return fmt.Errorf("source changed during move: %w", err)
	}
	if err := checkDirLocation(dp, filepath.Dir(dst.Abs())); err != nil {
		return err
	}
	return ctx.Err()
}

func moveError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, hostfs.ErrCrossDevice) {
		return fmt.Errorf("move across filesystem boundaries is unsupported: %w", err)
	}
	return fmt.Errorf("move failed. Check the source and destination before retrying: %w", err)
}

func pathInfo(p fspolicy.Path, info hostfs.FileMeta) map[string]any {
	typ := "file"
	if info.IsDir {
		typ = "directory"
	}
	return map[string]any{"path": p.Display, "type": typ, "size": info.Size, "modified": info.ModTime.UTC().Format(time.RFC3339Nano), "permissions": fmt.Sprintf("%04o", info.Mode.Perm())}
}

func (s *snapshot) fileInfo(ctx context.Context, raw json.RawMessage) (any, error) {
	var a struct {
		Path string `json:"path"`
	}
	if err := decode(raw, &a); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	p, file, meta, err := s.openRead(a.Path, false)
	if err == nil {
		defer file.Close()
		return pathInfo(p, meta), nil
	}
	if !errors.Is(err, hostfs.ErrNotRegular) {
		return nil, err
	}
	dir, dirMeta, dirErr := s.policy.OpenDir(p)
	if dirErr != nil {
		if errors.Is(dirErr, hostfs.ErrNotDir) {
			return nil, errors.New("unsupported file type")
		}
		return nil, dirErr
	}
	defer dir.Close()
	if err := s.policy.CheckOpened(p, dirMeta, dir.Path(), false); err != nil {
		return nil, err
	}
	return pathInfo(p, dirMeta), nil
}
