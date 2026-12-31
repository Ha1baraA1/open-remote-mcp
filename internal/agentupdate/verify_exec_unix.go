//go:build linux || darwin

package agentupdate

import "context"

func pinBuildInfoPath(context.Context, string, fileID) (func(), error) { return nil, nil }
