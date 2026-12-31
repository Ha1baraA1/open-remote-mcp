package web

import (
	"bytes"
	"compress/gzip"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"regexp"
	"strconv"
	"strings"
)

// AssetHandler serves the Console's GET /assets/{file...} route.
func AssetHandler(assets fs.FS) http.Handler {
	assetServer := http.StripPrefix("/assets/", http.FileServerFS(assets))
	compressed := precompressAssets(assets)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("file")
		if !fs.ValidPath(name) {
			http.NotFound(w, r)
			return
		}
		info, err := fs.Stat(assets, name)
		if err != nil || info.IsDir() {
			http.NotFound(w, r)
			return
		}
		if hashedAssetPattern.MatchString(name) {
			w.Header().Set("Cache-Control", "private, max-age=31536000, immutable")
		} else {
			w.Header().Set("Cache-Control", "private, max-age=3600")
		}
		if isCompressibleAsset(name) {
			w.Header().Add("Vary", "Accept-Encoding")
			if gz, ok := compressed[name]; ok && r.Header.Get("Range") == "" && acceptsGzip(r.Header.Values("Accept-Encoding")) {
				w.Header().Set("Content-Type", gz.contentType)
				w.Header().Set("Content-Encoding", "gzip")
				w.Header().Set("Content-Length", strconv.Itoa(len(gz.data)))
				w.WriteHeader(http.StatusOK)
				if r.Method != http.MethodHead {
					_, _ = w.Write(gz.data)
				}
				return
			}
		}
		assetServer.ServeHTTP(w, r)
	})
}

var hashedAssetPattern = regexp.MustCompile(`-[A-Za-z0-9_-]{8}\.[^./]+$`)

type compressedAsset struct {
	data        []byte
	contentType string
}

func precompressAssets(assets fs.FS) map[string]compressedAsset {
	out := make(map[string]compressedAsset)
	// Precompression is optional. Unavailable files still use the normal HTTP handler.
	_ = fs.WalkDir(assets, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !isCompressibleAsset(name) {
			return nil
		}
		raw, err := fs.ReadFile(assets, name)
		if err != nil || len(raw) == 0 {
			return nil
		}
		var buf bytes.Buffer
		// BestCompression is valid and bytes.Buffer never returns a write error.
		gw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
		_, _ = gw.Write(raw)
		_ = gw.Close()
		if buf.Len() >= len(raw) {
			return nil
		}
		contentType := mime.TypeByExtension(path.Ext(name))
		if contentType == "" {
			contentType = http.DetectContentType(raw)
		}
		out[name] = compressedAsset{data: buf.Bytes(), contentType: contentType}
		return nil
	})
	return out
}

func isCompressibleAsset(name string) bool {
	switch strings.ToLower(path.Ext(name)) {
	case ".js", ".mjs", ".css", ".svg", ".json", ".txt", ".xml", ".map":
		return true
	default:
		return false
	}
}

func acceptsGzip(values []string) bool {
	// A named coding takes precedence over '*', even if explicitly disabled.
	var wildcard, identity float64
	gzipWeight := -1.0
	for part := range strings.SplitSeq(strings.Join(values, ","), ",") {
		coding, params, err := mime.ParseMediaType(part)
		if err != nil {
			continue
		}
		weight := 1.0
		if raw, ok := params["q"]; ok {
			weight, err = strconv.ParseFloat(raw, 64)
			if err != nil || !(weight >= 0 && weight <= 1) {
				weight = 0
			}
		}
		switch coding {
		case "*":
			wildcard = weight
		case "gzip":
			gzipWeight = weight
		case "identity":
			identity = weight
		}
	}
	if gzipWeight < 0 {
		gzipWeight = wildcard
	}
	return gzipWeight > 0 && gzipWeight >= identity
}
