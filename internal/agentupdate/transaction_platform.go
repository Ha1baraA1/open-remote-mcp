//go:build linux || windows || darwin

package agentupdate

import (
	"errors"
	"fmt"
	"os"
)

func (s *lockedState) readRecord() (*updateRecord, error) {
	s.recordID = fileID{}
	f, id, err := s.openPrivateRecord(recordName)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("open Agent update record: %w", err)
	}
	defer f.Close()
	record, err := readUpdateRecord(f)
	if err == nil {
		s.recordID = id
	}
	return record, err
}

func (s *lockedState) writeRecord(record updateRecord) error {
	return s.writePrivateRecord("record-"+record.Nonce, recordName, record)
}

func (s *lockedState) removeRecord(record updateRecord) error {
	current, err := s.readRecord()
	if err != nil {
		return err
	}
	if current != nil && *current != record {
		return errors.New("Agent update record changed")
	}
	leftovers := [...]struct {
		name string
		id   fileID
	}{
		{record.candidate(), record.New},
		{record.previous(), record.Old},
	}
	// Check both identities before deleting either. Each deletion also checks
	// the identity against the object opened for that operation.
	for _, file := range leftovers {
		if err := s.verifyFile(file.name, file.id); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("inspect Agent update files: %w", err)
		}
	}
	for _, file := range leftovers {
		if err := s.removeFile(file.name, file.id); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("clean Agent update files: %w", err)
		}
	}
	return s.removePrivateRecord(recordName, s.recordID)
}
