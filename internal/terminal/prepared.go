package terminal

import "slices"

// Prepared is replacement terminal settings that are built but not yet in use.
type Prepared struct {
	install func()
	shell   string
	env     []string
}

// Install makes the settings current for commands and sessions started afterwards.
func (p *Prepared) Install() { p.install() }

func (p *Prepared) Shell() string { return p.shell }

// Environment is the filtered environment the installed settings will use.
func (p *Prepared) Environment() []string { return slices.Clone(p.env) }
