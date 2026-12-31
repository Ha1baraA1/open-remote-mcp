//go:build linux || windows || darwin

package hostfs

import "testing"

func TestParseDSCLAccountPlist(t *testing.T) {
	const sample = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>dsAttrTypeStandard:NFSHomeDirectory</key>
	<array>
		<string>/Volumes/Macintosh HD - External/Users/alice smith</string>
	</array>
	<key>dsAttrTypeStandard:RecordName</key>
	<array>
		<string>alice</string>
	</array>
	<key>dsAttrTypeStandard:UserShell</key>
	<array>
		<string>/bin/zsh</string>
	</array>
</dict>
</plist>`

	home, shell, err := parseDSCLAccountPlist([]byte(sample))
	if err != nil {
		t.Fatalf("parseDSCLAccountPlist: %v", err)
	}
	if home != "/Volumes/Macintosh HD - External/Users/alice smith" || shell != "/bin/zsh" {
		t.Fatalf("got home=%q shell=%q", home, shell)
	}

	if _, _, err := parseDSCLAccountPlist([]byte(`<plist version="1.0"><dict><key>UserShell</key><string>/bin/zsh</string></dict></plist>`)); err == nil {
		t.Fatal("accepted plist without NFSHomeDirectory")
	}
}
