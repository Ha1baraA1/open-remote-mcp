package integration

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"image"
	"image/png"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/oauth2"
)

func checkReadOnlyScreenshots(t *testing.T, client *http.Client, base, access, root string) {
	t.Helper()
	const device = "roots-agent"
	run, err := os.MkdirTemp(root, "run.")
	testutil.NoError(t, err)
	shot, note := filepath.Join(run, "shot.png"), filepath.Join(run, "note.txt")
	var data bytes.Buffer
	pattern := image.NewGray(image.Rect(0, 0, 64, 32))
	for i := range pattern.Pix {
		pattern.Pix[i] = byte(i)
	}
	testutil.NoError(t, png.Encode(&data, pattern))
	testutil.NoError(t, os.WriteFile(shot, data.Bytes(), 0600))
	testutil.NoError(t, os.WriteFile(note, []byte("screenshot notes"), 0600))
	revision := assertContent(t, client, base, access, device, note, "screenshot notes")
	listing, err := callTool(t.Context(), client, base, access, 11, "list_directory", map[string]any{"device": device, "path": run})
	testutil.Requiref(t, err == nil && !listing.IsError && bytes.Contains(listing.Structured, []byte("shot.png")), "listing: %s (%v)", listing.Structured, err)

	for _, version := range []string{"2025-06-18", "2025-11-25", "2026-07-28"} {
		t.Run(version, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			transport := &mcp.StreamableClientTransport{
				Endpoint: base + "/mcp", DisableStandaloneSSE: true, MaxRetries: -1,
				HTTPClient: oauth2.NewClient(ctx, oauth2.StaticTokenSource(&oauth2.Token{AccessToken: access})),
			}
			session, err := mcp.NewClient(&mcp.Implementation{Name: "integration", Version: "1"}, nil).
				Connect(ctx, transport, &mcp.ClientSessionOptions{ProtocolVersion: version})
			testutil.NoError(t, err)
			defer session.Close()
			testutil.Require(t, session.InitializeResult().ProtocolVersion == version, "unexpected protocol negotiation")
			result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "read_image", Arguments: map[string]any{
				"device": device, "path": shot, "max_dimension": json.Number("6.4e1"),
			}})
			testutil.NoError(t, err)
			testutil.Requiref(t, !result.IsError && len(result.Content) == 2, "read_image: %+v", result)
			text, ok := result.Content[0].(*mcp.TextContent)
			meta, err := json.Marshal(result.StructuredContent)
			testutil.NoError(t, err)
			if !ok || text.Text != string(meta) || !strings.Contains(text.Text, `"mime_type":"image/png"`) ||
				strings.Contains(text.Text, base64.StdEncoding.EncodeToString(data.Bytes())) {
				t.Fatalf("expected only image metadata in text and structured content: %+v", result)
			}
			img, ok := result.Content[1].(*mcp.ImageContent)
			if !ok || img.MIMEType != "image/png" || !bytes.Equal(img.Data, data.Bytes()) {
				t.Fatalf("missing or altered MCP image block: %+v", result.Content[1])
			}
		})
	}

	for _, tc := range []struct {
		tool string
		args map[string]any
	}{
		{"write_file", map[string]any{"path": run + "/new.txt", "content": "new", "if_absent": true}},
		{"edit_file", map[string]any{"path": note, "if_revision": revision, "old_text": "notes", "new_text": "updates"}},
		{"move_file", map[string]any{"source": note, "destination": "projects/moved.txt"}},
		{"move_file", map[string]any{"source": "projects/project.txt", "destination": run + "/moved.txt"}},
	} {
		tc.args["device"] = device
		failure := expectToolFailure(t, client, base, access, 12, tc.tool, tc.args, "")
		testutil.Requiref(t, strings.Contains(failure.Error, "read-only"), "%s: %+v", tc.tool, failure)
	}
	other := root + "-other"
	testutil.NoError(t, os.Mkdir(other, 0700))
	testutil.NoError(t, os.Symlink(other, run+"/linked-dir"))
	for tool, payload := range map[string][]byte{"read_image": data.Bytes(), "read_file": []byte("private")} {
		outside := filepath.Join(other, tool)
		testutil.NoError(t, os.WriteFile(outside, payload, 0600))
		testutil.NoError(t, os.Symlink(outside, run+"/symlink-"+tool))
		// Keep the neighboring file single-linked so the root check must reject it.
		testutil.NoError(t, os.WriteFile(outside+"-copy", payload, 0600))
		testutil.NoError(t, os.Link(outside+"-copy", run+"/hardlink-"+tool))
		for _, path := range []string{run, outside, root + "/../" + filepath.Base(other) + "/" + tool,
			run + "/symlink-" + tool, run + "/hardlink-" + tool, run + "/linked-dir/" + tool} {
			expectToolFailure(t, client, base, access, 13, tool, map[string]any{"device": device, "path": path}, "")
		}
	}
}
