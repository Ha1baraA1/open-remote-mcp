package web

import (
	"embed"
	"html"
	"io/fs"
	"strings"
)

// Build the console with npm run build before compiling the Hub.
//
//go:embed dist/assets
var builtAssets embed.FS

//go:embed dist/index.html
var indexHTML string

func Assets() (fs.FS, error) {
	return fs.Sub(builtAssets, "dist/assets")
}

// Shell only fills the CSP nonce in the static Vite entry point.
func Shell(nonce string) string {
	return strings.ReplaceAll(indexHTML, "CONSOLE_CSP_NONCE", html.EscapeString(nonce))
}
