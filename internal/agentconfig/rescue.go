//go:build linux || windows || darwin

package agentconfig

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/hostfs"
)

// PrimaryRunLockPath identifies the private lock independently of the process
// environment and the availability of credential-encrypted storage.
func PrimaryRunLockPath(statePath string) (string, error) {
	if !filepath.IsAbs(statePath) {
		return "", errors.New("managed Agent config path must be absolute")
	}
	key := filepath.Clean(statePath)
	dir, err := primaryRunLockDir(key)
	if err != nil {
		return "", err
	}
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		key = strings.ToLower(key)
	}
	digest := sha256.Sum256([]byte(key))
	return filepath.Join(dir, hex.EncodeToString(digest[:])+".lock"), nil
}

// CheckRunLockDir validates the run-lock namespace and any existing lock file
// without creating files or acquiring locks.
func CheckRunLockDir(statePath string) error {
	return inspectRunLock(statePath, func(*os.File) error { return nil })
}

// Running checks the run lock without creating files or waiting. A probe
// only takes a shared lock, so probes do not contend with one another.
func Running(statePath string) (bool, error) {
	err := inspectRunLock(statePath, func(f *os.File) error {
		busy, err := probeSharedRunLock(f)
		if busy {
			return ErrBusy
		}
		return err
	})
	if errors.Is(err, ErrBusy) {
		return true, nil
	}
	return false, err
}

func inspectRunLock(statePath string, inspect func(*os.File) error) error {
	primary, err := PrimaryRunLockPath(statePath)
	if err != nil {
		return err
	}
	store, err := openRunLockStore(primary)
	if err != nil {
		return err
	}
	defer store.Close()
	if err := store.openDirectory(false); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	name := filepath.Base(primary)
	if err := store.checkDirectory(name); err != nil {
		return err
	}
	f, meta, _, err := store.dir.OpenFileReadNoFollow(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	if meta.Nlink != 1 {
		return hostfs.ErrHardLink
	}
	if err := hostfs.VerifySecurity(f, hostfs.SecPrivate, false, "Agent run lock"); err != nil {
		return err
	}
	return inspect(f)
}

func openRunLockStore(primary string) (*Store, error) {
	return Open(strings.TrimSuffix(primary, ".lock"), func(string) bool { return false }, nil)
}

const (
	runLockProbeGrace = 250 * time.Millisecond
	runLockProbeRetry = 5 * time.Millisecond
)

// Hold takes the Agent's run lock, or returns ErrBusy while another Agent
// process holds it. The lock lasts until release is called or the process exits.
func Hold(statePath string) (release func(), err error) {
	deadline := time.Now().Add(runLockProbeGrace)
	for {
		release, err := holdRunLock(statePath)
		if !errors.Is(err, ErrBusy) {
			return release, err
		}
		// Only exclusive holders mean an Agent is running or being reset.
		// A shared probe racing with this attempt can release before we retry.
		running, err := Running(statePath)
		if err != nil {
			return nil, err
		}
		if running {
			return nil, ErrBusy
		}
		if !time.Now().Before(deadline) {
			return nil, errors.New("Agent run lock remains temporarily busy")
		}
		time.Sleep(runLockProbeRetry)
	}
}

func holdRunLock(statePath string) (release func(), err error) {
	primary, err := PrimaryRunLockPath(statePath)
	if err != nil {
		return nil, err
	}
	// Store's directory and lock helpers enforce owner, ACL and link checks on
	// both platforms. The auxiliary path is stable even for read-only installs.
	store, err := openRunLockStore(primary)
	if err != nil {
		return nil, err
	}
	primaryRelease, err := store.prepareWrite(context.Background(), store.name)
	if err != nil {
		_ = store.Close()
		return nil, err
	}
	return func() {
		primaryRelease()
		_ = store.Close()
	}, nil
}

// ResetMarkerPath marks a state that was removed by Reset, so the next start
// reports "reset" instead of "absent".
func ResetMarkerPath(statePath string) string { return statePath + ".reset" }

func ResetMarked(statePath string) bool {
	store, err := Open(statePath, func(string) bool { return false }, nil)
	if err != nil {
		return false
	}
	defer store.Close()
	raw, err := store.readFile(store.name + ".reset")
	return err == nil && raw != nil
}

// ClearResetMarker is best effort: a stale marker only affects a status label.
func ClearResetMarker(statePath string) {
	store, err := Open(statePath, func(string) bool { return false }, nil)
	if err != nil {
		return
	}
	defer store.Close()
	if err := store.openDirectory(false); err != nil {
		return
	}
	unlock, err := store.lock(store.name)
	if err != nil {
		return
	}
	defer unlock()
	if err := store.checkDirectory(store.name); err != nil {
		return
	}
	if err := store.removeResetFile(store.name + ".reset"); err == nil {
		_ = store.syncResetDirectory()
	}
}

// Reset removes the managed record, keeping a private backup. It fails with
// ErrBusy while an Agent holds the run lock. Backup is empty when no record existed.
func Reset(statePath string) (string, error) {
	return withStoppedAgent(statePath, (*Store).reset)
}

func withStoppedAgent(statePath string, action func(*Store) (string, error)) (string, error) {
	release, err := Hold(statePath)
	if err != nil {
		return "", err
	}
	defer release()
	store, err := Open(statePath, func(string) bool { return false }, nil)
	if err != nil {
		return "", err
	}
	defer store.Close()
	return action(store)
}

// RepairStatus removes a corrupt private receipt after saving a private backup.
// An Agent must be stopped, and valid receipts remain in place.
func RepairStatus(statePath, deviceID string) (string, error) {
	return withStoppedAgent(statePath, func(s *Store) (string, error) {
		return s.repairStatus(deviceID)
	})
}

func (s *Store) repairStatus(deviceID string) (string, error) {
	check := func(current *AgentLocalStatus, err error) error {
		if current != nil && current.DeviceID != deviceID {
			return errors.New("Agent status belongs to a different device")
		}
		return err
	}
	// Avoid creating a status directory or lock for a missing or valid receipt.
	if err := check(s.ReadStatus()); !errors.Is(err, ErrStatusCorrupt) {
		return "", err
	}
	unlock, err := s.prepareWrite(context.Background(), statusName)
	if err != nil {
		return "", err
	}
	defer unlock()
	raw, id, err := s.readLockedWithID(statusName)
	if err := check(decodeStatus(raw, err)); !errors.Is(err, ErrStatusCorrupt) {
		return "", err
	}
	var header struct {
		DeviceID string `json:"device_id"`
	}
	if json.Unmarshal(raw, &header) == nil && header.DeviceID != "" && header.DeviceID != deviceID {
		return "", errors.New("Agent status belongs to a different device")
	}
	if !id.Valid() {
		return "", hostfs.ErrIdentityChanged
	}
	name := statusName + ".bak-" + rand.Text()
	if err := s.createPrivateFile(name, raw); err != nil {
		return "", fmt.Errorf("write Agent status backup: %w", err)
	}
	backup := filepath.Join(filepath.Dir(s.path), name)
	if err := errors.Join(s.parentSyncErr, s.sync(s.dir), s.checkDirectory(statusName)); err != nil {
		return backup, fmt.Errorf("could not confirm Agent status backup at %s: %w", backup, err)
	}
	if err := s.dir.DeleteVerified(statusName, id); err != nil {
		return backup, fmt.Errorf("remove corrupt Agent status with backup at %s: %w", backup, err)
	}
	if err := errors.Join(s.sync(s.dir), s.checkDirectory(statusName)); err != nil {
		return backup, fmt.Errorf("%w: status backup saved to %s: %w", ErrUnconfirmed, backup, err)
	}
	return backup, nil
}

func (s *Store) reset() (string, error) {
	return s.resetWithOps(s.removeResetFile, s.syncResetDirectory)
}

// The marker and a synced backup precede removal. A present record takes
// precedence over a marker at startup, including after an interrupted reset.
func (s *Store) resetWithOps(remove func(string) error, syncDir func() error) (backup string, err error) {
	original, err := s.Read()
	if err != nil {
		return "", fmt.Errorf("read managed Agent config: %w", err)
	}
	if original == nil {
		return "", nil
	}
	unlock, err := s.prepareWrite(context.Background(), s.name)
	if err != nil {
		return "", err
	}
	defer unlock()
	raw, err := s.readLocked(s.name)
	if err != nil {
		return "", fmt.Errorf("read managed Agent config: %w", err)
	}
	if !sameManagedConfigBytes(original, raw) {
		return "", ErrConflict
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}
	backupName := s.name + ".bak-" + hex.EncodeToString(nonce[:])
	backup = filepath.Join(filepath.Dir(s.path), backupName)
	if err := s.createPrivateFile(backupName, raw); err != nil {
		return "", fmt.Errorf("write managed Agent config backup: %w", err)
	}
	marker := s.name + ".reset"
	created, err := s.ensureResetMarker(marker)
	cleanup := func() error {
		var cleanupErr error
		if created {
			cleanupErr = s.removeResetFile(marker)
		}
		cleanupErr = errors.Join(cleanupErr, s.removeResetFile(backupName), syncDir())
		return cleanupErr
	}
	if err != nil {
		return "", errors.Join(fmt.Errorf("mark managed Agent config reset: %w", err), cleanup())
	}
	if err := errors.Join(syncDir(), s.checkDirectory(s.name)); err != nil {
		return "", errors.Join(fmt.Errorf("sync managed Agent config reset: %w", err), cleanup())
	}
	if err := remove(s.name); err != nil {
		current, readErr := s.readLocked(s.name)
		if readErr == nil && sameManagedConfigBytes(current, raw) {
			return "", errors.Join(fmt.Errorf("remove managed Agent config: %w", err), cleanup())
		}
		return backup, fmt.Errorf("%w: removal outcome is uncertain; backup saved to %s: %v", ErrUnconfirmed, backup, errors.Join(err, readErr))
	}
	if err := errors.Join(syncDir(), s.checkDirectory(s.name)); err != nil {
		return backup, fmt.Errorf("%w: reset backup saved to %s: %v", ErrUnconfirmed, backup, err)
	}
	return backup, nil
}

func (s *Store) ensureResetMarker(name string) (bool, error) {
	err := s.createPrivateFile(name, nil)
	if err == nil {
		return true, nil
	}
	if !errors.Is(err, os.ErrExist) {
		return false, err
	}
	f, meta, _, err := s.dir.OpenFileReadNoFollow(name)
	if err != nil {
		return false, err
	}
	defer f.Close()
	return false, verifyStateFile(f, meta)
}

func (s *Store) removeResetFile(name string) error { return s.dir.DeleteNoFollow(name) }

func (s *Store) syncResetDirectory() error { return s.sync(s.dir) }
