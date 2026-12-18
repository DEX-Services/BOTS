package api

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/dex/bots/internal/runtime"
)

// Uses the real routes and production middleware behind an upstream with an
// absolute write timeout, mirroring bots's 30s setting on a shorter clock.
// A real TLS gateway exercises both browser protocol variants and prefix strip.
func TestIndexStreamSurvivesServerWriteTimeout(t *testing.T) {
	service := NewServer(nil, &runtime.Manager{}, nil, nil)
	handler := CORS(map[string]bool{"https://www.bitdx.me": true}, RateLimit(MaxBody(service.Routes())))
	bots := httptest.NewUnstartedServer(handler)
	bots.Config.WriteTimeout = 650 * time.Millisecond
	bots.Start()
	defer bots.Close()
	target, err := url.Parse(bots.URL)
	if err != nil {
		t.Fatal(err)
	}
	gateway := httptest.NewUnstartedServer(http.StripPrefix("/bots", httputil.NewSingleHostReverseProxy(target)))
	gateway.EnableHTTP2 = true
	gateway.StartTLS()
	defer gateway.Close()

	for _, tc := range []struct {
		name string
		url  string
		h2   bool
	}{
		{"direct-http1", bots.URL + "/index/stream?base=BI2X", false},
		{"gateway-http1", gateway.URL + "/bots/index/stream?base=BI2X", false},
		{"gateway-http2", gateway.URL + "/bots/index/stream?base=BI2X", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tlsConfig := gateway.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
			tlsConfig.NextProtos = nil
			transport := &http.Transport{TLSClientConfig: tlsConfig}
			defer transport.CloseIdleConnections()
			var protocols http.Protocols
			if tc.h2 {
				protocols.SetHTTP2(true)
			} else {
				protocols.SetHTTP1(true)
			}
			transport.Protocols = &protocols
			client := &http.Client{Transport: transport}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			req, err := http.NewRequestWithContext(ctx, http.MethodGet, tc.url, nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Origin", "https://www.bitdx.me")
			req.Header.Set("Accept", "text/event-stream")
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK || (resp.ProtoMajor == 2) != tc.h2 {
				t.Fatalf("unexpected response: %s %s", resp.Proto, resp.Status)
			}
			if got := resp.Header.Get("Content-Type"); got != "text/event-stream" {
				t.Fatalf("unexpected Content-Type %q", got)
			}
			if got := resp.Header.Get("Access-Control-Allow-Origin"); got != "https://www.bitdx.me" {
				t.Fatalf("unexpected browser CORS origin %q", got)
			}

			reader := bufio.NewReader(resp.Body)
			for frame := 1; frame <= 3; frame++ {
				line, err := reader.ReadString('\n')
				if err != nil {
					t.Fatalf("SSE frame %d lost before client closed: %v", frame, err)
				}
				payload, ok := strings.CutPrefix(line, "data: ")
				if !ok {
					t.Fatalf("invalid SSE frame %d: %q", frame, line)
				}
				var data struct {
					Base  string `json:"base"`
					Price string `json:"price"`
				}
				if err := json.Unmarshal([]byte(payload), &data); err != nil || data.Base != "BI2X" || data.Price != "0" {
					t.Fatalf("incorrect fixture snapshot: %#v (%v)", data, err)
				}
				if blank, err := reader.ReadString('\n'); err != nil || blank != "\n" {
					t.Fatalf("invalid SSE terminator: %q (%v)", blank, err)
				}
			}
		})
	}
}

// ResponseController checks FlushError before the legacy no-return Flush method.
// A blocked or disconnected client must not leave the stream loop running.
type failedIndexFlushWriter struct {
	*httptest.ResponseRecorder
	deadlines []time.Time
	flushes   int
}

func (w *failedIndexFlushWriter) SetWriteDeadline(deadline time.Time) error {
	w.deadlines = append(w.deadlines, deadline)
	return nil
}

func (w *failedIndexFlushWriter) FlushError() error {
	w.flushes++
	return errors.New("fixture: connection is gone")
}

func TestIndexStreamStopsOnFlushError(t *testing.T) {
	service := NewServer(nil, &runtime.Manager{}, nil, nil)
	writer := &failedIndexFlushWriter{ResponseRecorder: httptest.NewRecorder()}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	request := httptest.NewRequest(http.MethodGet, "/index/stream?base=BI2X", nil).WithContext(ctx)
	service.Routes().ServeHTTP(writer, request)
	if ctx.Err() != nil || writer.flushes != 1 {
		t.Fatalf("disconnected stream did not stop at the first flush error: flushes=%d ctx=%v", writer.flushes, ctx.Err())
	}
	if len(writer.deadlines) != 2 || !writer.deadlines[0].IsZero() || time.Until(writer.deadlines[1]) <= 0 || time.Until(writer.deadlines[1]) > indexStreamWriteTimeout {
		t.Fatalf("expected inherited deadline cleared and flush bounded by %v; observed %v", indexStreamWriteTimeout, writer.deadlines)
	}
}
