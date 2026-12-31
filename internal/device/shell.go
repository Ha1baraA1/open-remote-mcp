package device

// Shell describes one terminal executable discovered on an Agent host.
type Shell struct {
	Path      string `json:"path"`
	Family    string `json:"family"`
	Source    string `json:"source"`
	Auto      bool   `json:"auto,omitempty"`
	Supported bool   `json:"supported"`
}

const MaxShells = 64

// ValidShells validates an Agent-reported shell list for the given platform.
func ValidShells(shells []Shell, windows bool) bool {
	if len(shells) > MaxShells {
		return false
	}
	seen := make(map[string]bool, len(shells))
	for _, s := range shells {
		if !ValidHostPath(s.Path) || IsWindowsHostPath(s.Path) != windows || seen[s.Path] ||
			s.Family == "" || len(s.Family) > 32 || s.Source == "" || len(s.Source) > 32 {
			return false
		}
		seen[s.Path] = true
	}
	return true
}
