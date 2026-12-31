package agentupdate

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
	"github.com/Ha1baraA1/open-remote-mcp/internal/strictjson"
)

const (
	recordName     = "transaction.json"
	maxRecordBytes = 1024
)

type fileID struct {
	Dev uint64 `json:"device"`
	Ino uint64 `json:"inode"`
}

func (id fileID) valid() bool { return id.Ino != 0 }

type updateRecord struct {
	Nonce   string `json:"nonce"`
	Version string `json:"version"`
	Old     fileID `json:"old"`
	New     fileID `json:"new"`
}

func (r updateRecord) candidate() string { return r.binaryName("candidate-") }
func (r updateRecord) previous() string  { return r.binaryName("previous-") }

func (r updateRecord) binaryName(prefix string) string {
	if runtime.GOOS == "windows" {
		return prefix + r.Nonce + ".exe"
	}
	return prefix + r.Nonce
}

func readUpdateRecord(reader io.Reader) (*updateRecord, error) {
	data, err := io.ReadAll(io.LimitReader(reader, maxRecordBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxRecordBytes {
		return nil, errors.New("Agent update record exceeds its size limit")
	}
	var record updateRecord
	if err := strictjson.DecodeBytes(data, &record, strictjson.Options{}); err != nil {
		return nil, fmt.Errorf("read Agent update record: %w", err)
	}
	if len(record.Nonce) != 32 || strings.Trim(record.Nonce, "0123456789abcdef") != "" ||
		!record.Old.valid() || !record.New.valid() || record.Old == record.New || !agentrelease.ValidVersion(record.Version) {
		return nil, errors.New("invalid Agent update record")
	}
	return &record, nil
}

// writeUpdateRecord syncs the encoded record and closes file, including on error.
func writeUpdateRecord(file *os.File, record updateRecord) error {
	err := json.NewEncoder(file).Encode(record)
	if err == nil {
		err = file.Sync()
	}
	return errors.Join(err, file.Close())
}
