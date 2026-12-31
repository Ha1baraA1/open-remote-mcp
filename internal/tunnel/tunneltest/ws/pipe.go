// Package ws provides in-memory WebSocket pairs for tunnel tests.
package ws

import (
	"bufio"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/coder/websocket"
)

type pipeWriter struct {
	*httptest.ResponseRecorder
	conn net.Conn
}

func (w pipeWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return w.conn, bufio.NewReadWriter(bufio.NewReader(w.conn), bufio.NewWriter(w.conn)), nil
}

// Transport delivers the server side of each dial to the receiving test.
type Transport chan *websocket.Conn

func (tr Transport) RoundTrip(r *http.Request) (*http.Response, error) {
	client, server := net.Pipe()
	w := pipeWriter{httptest.NewRecorder(), server}
	peer, err := websocket.Accept(w, r, nil)
	if err != nil {
		client.Close()
		server.Close()
		return nil, err
	}
	select {
	case tr <- peer:
		resp := w.Result()
		resp.Body = client
		return resp, nil
	case <-r.Context().Done():
		client.Close()
		peer.CloseNow()
		return nil, r.Context().Err()
	}
}

// Pipe returns a connected pair. The caller owns both connections.
func Pipe(t testing.TB) (server, client *websocket.Conn) {
	t.Helper()
	tr := make(Transport, 1)
	client, _, err := websocket.Dial(t.Context(), "ws://example.test", &websocket.DialOptions{
		HTTPClient: &http.Client{Transport: tr},
	})
	if err != nil {
		t.Fatal(err)
	}
	return <-tr, client
}
