package web_test

import (
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/web"
)

func TestAssetHandler(t *testing.T) {
	jsBody := strings.Repeat("console.log('remote-mcp');\n", 40)
	cssBody := strings.Repeat(":root{--primary:#8839ef;}\n", 40)
	unhashedBody := strings.Repeat("document.documentElement.dataset.theme='dark';\n", 10)
	tinyBody := "x();"
	pngBody := "\x89PNG\r\n\x1a\n" + strings.Repeat("x", 1000)
	assets := fstest.MapFS{
		"index-AbCd1234.js":         {Data: []byte(jsBody)},
		"nested/chunk-EfGh5678.css": {Data: []byte(cssBody)},
		"legacy-init.js":            {Data: []byte(unhashedBody)},
		"tiny.js":                   {Data: []byte(tinyBody)},
		"logo-12345678.png":         {Data: []byte(pngBody)},
	}
	mux := http.NewServeMux()
	mux.Handle("GET /assets/{file...}", web.AssetHandler(assets))
	request := func(method, path string, accept []string, byteRange string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, nil)
		for _, value := range accept {
			r.Header.Add("Accept-Encoding", value)
		}
		if byteRange != "" {
			r.Header.Set("Range", byteRange)
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}

	const (
		js        = "/assets/index-AbCd1234.js"
		immutable = "private, max-age=31536000, immutable"
		hour      = "private, max-age=3600"
	)
	for _, tc := range []struct {
		name, path            string
		accept                []string
		status                int
		cache, encoding, body string
	}{
		{"missing", "/assets/missing-AbCd1234.js", []string{"gzip"}, 404, "", "", ""},
		{"plain", js, nil, 200, immutable, "", jsBody},
		{"multiple headers", js, []string{"br", "GZip;q=0.5"}, 200, immutable, "gzip", jsBody},
		{"wildcard", js, []string{"*, identity;q=0"}, 200, immutable, "gzip", jsBody},
		{"excluded", js, []string{"*", "gzip;q=0"}, 200, immutable, "", jsBody},
		{"prefer identity", js, []string{"gzip;q=0.2, identity;q=0.8"}, 200, immutable, "", jsBody},
		{"nested", "/assets/nested/chunk-EfGh5678.css", []string{"gzip"}, 200, immutable, "gzip", cssBody},
		{"unhashed", "/assets/legacy-init.js", []string{"gzip"}, 200, hour, "gzip", unhashedBody},
		{"tiny", "/assets/tiny.js", []string{"gzip"}, 200, hour, "", tinyBody},
		{"binary", "/assets/logo-12345678.png", []string{"gzip"}, 200, immutable, "", pngBody},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := request(http.MethodGet, tc.path, tc.accept, "")
			testutil.Requiref(t, w.Code == tc.status, "status = %d, want %d", w.Code, tc.status)
			h := w.Header()
			testutil.Requiref(t, h.Get("Cache-Control") == tc.cache && h.Get("Content-Encoding") == tc.encoding, "cache or encoding headers: %v", h)
			if tc.status != http.StatusOK {
				return
			}
			testutil.Requiref(t, tc.path != js || strings.Contains(h.Get("Vary"), "Accept-Encoding"), "missing Vary: %v", h)
			if tc.encoding == "" {
				testutil.Require(t, w.Body.String() == tc.body, "plain asset body mismatch")
				return
			}
			if h.Get("Content-Length") != strconv.Itoa(w.Body.Len()) {
				t.Fatalf("gzip Content-Length = %q, want %d", h.Get("Content-Length"), w.Body.Len())
			}
			gr, err := gzip.NewReader(w.Body)
			testutil.NoError(t, err)
			defer gr.Close()
			if body, err := io.ReadAll(gr); err != nil || string(body) != tc.body {
				t.Fatalf("gunzipped body mismatch: %v", err)
			}
		})
	}

	gzipHeader := []string{"gzip"}
	head := request(http.MethodHead, js, gzipHeader, "")
	get := request(http.MethodGet, js, gzipHeader, "")
	if head.Code != http.StatusOK || head.Body.Len() != 0 || head.Header().Get("Content-Encoding") != "gzip" ||
		head.Header().Get("Content-Length") != strconv.Itoa(get.Body.Len()) {
		t.Fatalf("HEAD response headers: %v, body length %d", head.Header(), head.Body.Len())
	}

	w := request(http.MethodGet, js, gzipHeader, "bytes=0-9")
	if w.Code != http.StatusPartialContent || w.Header().Get("Content-Encoding") != "" || w.Body.String() != jsBody[:10] {
		t.Fatalf("range response: %d %v body=%q", w.Code, w.Header(), w.Body)
	}
}
