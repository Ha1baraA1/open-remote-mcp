//go:build android && !cgo

package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"time"
)

func androidDNSWarning(ctx context.Context, hubURL string) string {
	u, err := url.Parse(hubURL)
	if err != nil {
		return ""
	}
	host := u.Hostname()
	if _, err := netip.ParseAddr(host); err == nil {
		return ""
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if _, err := net.DefaultResolver.LookupHost(ctx, host); err != nil {
		return fmt.Sprintf("Android pure-Go DNS could not resolve %q: %v. Check the system hosts mapping or use a CGO Agent build with Android DNS support", host, err)
	}
	return ""
}
