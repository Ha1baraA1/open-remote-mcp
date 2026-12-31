package procgroup

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestProcessGroupProbeRequiresCompleteProcView(t *testing.T) {
	for _, tc := range []struct {
		name, mountOptions string
		complete           bool
	}{
		{name: "all processes visible", mountOptions: "rw,hidepid=off", complete: true},
		{name: "other users' processes hidden", mountOptions: "rw,hidepid=2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			for _, pid := range []string{"1", "2"} {
				testutil.NoError(t, os.Mkdir(filepath.Join(root, pid), 0700))
			}
			testutil.NoError(t, os.Symlink("1", filepath.Join(root, "self")))
			mount := "14 13 0:8 / /proc rw - proc proc " + tc.mountOptions + "\n"
			testutil.NoError(t, os.WriteFile(filepath.Join(root, "1", "mountinfo"), []byte(mount), 0600))
			testutil.NoError(t, os.WriteFile(filepath.Join(root, "2", "stat"), []byte("2 (worker ) name) Z 1 2"), 0600))
			probe := processGroupProbe{procRoot: root, self: 1, getpgid: func(int) (int, error) { return 1, nil }}
			if pid, complete := probe.liveMember(2); pid != 0 || complete != tc.complete {
				t.Fatalf("liveMember() = (%d, %t), want (0, %t)", pid, complete, tc.complete)
			}
		})
	}
}
