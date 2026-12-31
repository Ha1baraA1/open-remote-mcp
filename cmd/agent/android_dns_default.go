//go:build linux && (!android || cgo)

package main

import "context"

func androidDNSWarning(context.Context, string) string { return "" }
