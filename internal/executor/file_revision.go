//go:build linux || windows || darwin

package executor

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"hash"
	"strings"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/executor/fspolicy"
	"github.com/Ha1baraA1/open-remote-mcp/internal/hostfs"
)

// Executors in the same Agent process share revisions across policy reloads and reconnects.
var fileRevisionKey = func() (key [32]byte) {
	rand.Read(key[:])
	return key
}()

type fileRevision [sha256.Size]byte

func (r *fileRevision) UnmarshalJSON(raw []byte) error {
	var token string
	if err := json.Unmarshal(raw, &token); err != nil {
		return err
	}
	encoded, ok := strings.CutPrefix(token, "r1.")
	if !ok || len(encoded) != base64.RawURLEncoding.EncodedLen(len(r)) {
		return errors.New("invalid if_revision")
	}
	n, err := base64.RawURLEncoding.Strict().Decode(r[:], []byte(encoded))
	if err != nil || n != len(r) {
		return errors.New("invalid if_revision")
	}
	return nil
}

func newFileMAC(ctx context.Context, p fspolicy.Path, id hostfs.FileID) hash.Hash {
	header := []byte("remote-mcp/file/r1\x00")
	for _, s := range [...]string{device.CallInfoFrom(ctx).GrantID, hostfs.CanonicalKey(p.Abs())} {
		header = binary.BigEndian.AppendUint64(header, uint64(len(s)))
		header = append(header, s...)
	}
	header = binary.BigEndian.AppendUint64(header, id.Dev)
	header = binary.BigEndian.AppendUint64(header, id.Ino)
	mac := hmac.New(sha256.New, fileRevisionKey[:])
	mac.Write(header)
	return mac
}

func encodeFileRevision(mac hash.Hash) string {
	return "r1." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}
