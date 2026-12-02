//go:build linux || windows

package managedtunnel_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openai/tunnel-client/pkg/controlplane/wiretypes"
	"github.com/openai/tunnel-client/testsupport/mocktunnelservice"
)

func rpcCommand(id, payload string) json.RawMessage {
	return mocktunnelservice.NewCommand(id, json.RawMessage(payload), http.Header{
		"Accept":       {"application/json, text/event-stream"},
		"Content-Type": {"application/json"},
	})
}

// managedPlane is a test-only HTTP control plane using the pinned upstream
// wire contract. Unlike the fixed-count upstream mock, it treats notifications
// as nonterminal frames and advances only on a correlated terminal response.
type managedPlane struct {
	key, prefix   string
	commands      []json.RawMessage
	server        *httptest.Server
	mu            sync.Mutex
	next          int
	delivered     bool
	paused        bool
	firstPoll     chan struct{}
	polled        bool
	notifications int
	responses     []wiretypes.TunnelResponsePayload
	done          chan struct{}
	err           error
}

func newManagedPlane(t *testing.T, key, tunnelID string, commands []json.RawMessage) *managedPlane {
	t.Helper()
	p := &managedPlane{key: key, prefix: "/v1/tunnels/" + tunnelID, commands: commands, done: make(chan struct{}), firstPoll: make(chan struct{})}
	p.server = httptest.NewServer(p)
	t.Cleanup(p.server.Close)
	return p
}

func (p *managedPlane) BaseURL() *url.URL {
	u, _ := url.Parse(p.server.URL)
	return u
}

// Only a fully completed scenario can accept a new batch. Callers stop
// the preceding service before enqueueing; old responses remain evidence.
func (p *managedPlane) enqueueAfterIdle(commands []json.RawMessage) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.err != nil || p.delivered || p.next != len(p.commands) ||
		len(p.responses) != len(p.commands) || len(commands) == 0 {
		return errors.New("control plane is not idle or batch is empty")
	}
	p.commands = append(p.commands, commands...)
	p.done = make(chan struct{})
	return nil
}

func (p *managedPlane) WaitUntilIdle(ctx context.Context) error {
	p.mu.Lock()
	done := p.done
	p.mu.Unlock()
	select {
	case <-done:
		p.mu.Lock()
		defer p.mu.Unlock()
		return p.err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (p *managedPlane) terminalResponses(t *testing.T) []wiretypes.TunnelResponsePayload {
	t.Helper()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.err != nil || p.next != len(p.commands) || len(p.responses) != len(p.commands) {
		t.Fatalf("incomplete or invalid terminal sequence: %v", p.err)
	}
	return append([]wiretypes.TunnelResponsePayload(nil), p.responses...)
}

// Called under mu. Unexpected frames are a test failure, not silently dropped.
func (p *managedPlane) reject(w http.ResponseWriter, reason string) {
	if p.err == nil {
		p.err = errors.New(reason)
		if p.next < len(p.commands) {
			close(p.done)
		}
	}
	http.Error(w, reason, http.StatusBadRequest)
}

func (p *managedPlane) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != p.prefix+"/poll" && r.URL.Path != p.prefix+"/response" {
		http.NotFound(w, r)
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer "+p.key || r.Header.Get("Accept") != "application/json" {
		p.reject(w, "invalid control-plane authentication or accept header")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if r.URL.Path == p.prefix+"/poll" && r.Method == http.MethodGet {
		if !p.polled {
			close(p.firstPoll)
			p.polled = true
		}
		commands := []json.RawMessage{}
		if p.err == nil && !p.paused && !p.delivered && p.next < len(p.commands) {
			commands = append(commands, p.commands[p.next])
			p.delivered = true
		}
		if err := json.NewEncoder(w).Encode(wiretypes.PolledCommandEnvelope{Commands: commands}); err != nil {
			p.reject(w, "cannot encode command envelope")
		}
		return
	}
	if r.URL.Path != p.prefix+"/response" || r.Method != http.MethodPost ||
		r.Header.Get("Content-Type") != "application/json" || !p.delivered || p.next >= len(p.commands) || p.err != nil {
		p.reject(w, "unexpected response request")
		return
	}
	var frame wiretypes.TunnelResponsePayload
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20))
	if err := decoder.Decode(&frame); err != nil {
		p.reject(w, "invalid response envelope")
		return
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		p.reject(w, "trailing response data")
		return
	}
	var command wiretypes.RawJSONRPCPolledCommand
	if err := json.Unmarshal(p.commands[p.next], &command); err != nil ||
		frame.RequestID != command.RequestID || r.Header.Get("X-Tunnel-Shard-Token") != command.ShardToken ||
		frame.ResponseCode < 200 || frame.ResponseCode >= 300 {
		p.reject(w, "uncorrelated or unsuccessful MCP response")
		return
	}
	var request, response struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Method  string          `json:"method"`
		Result  json.RawMessage `json:"result"`
		Error   json.RawMessage `json:"error"`
		Params  json.RawMessage `json:"params"`
	}
	if err := json.Unmarshal(command.JSONRPC, &request); err != nil {
		p.reject(w, "invalid fixture command")
		return
	}
	if frame.ResponseType == wiretypes.ResponsePayloadJSONRPCNotify {
		if err := json.Unmarshal(frame.JSONResponse, &response); err != nil ||
			response.JSONRPC != "2.0" || !strings.HasPrefix(response.Method, "notifications/") ||
			len(response.ID) != 0 || len(response.Result) != 0 || len(response.Error) != 0 ||
			p.notifications >= 256 {
			p.reject(w, "invalid or excessive nonterminal notification")
			return
		}
		p.notifications++
	} else {
		if len(request.ID) == 0 {
			if frame.ResponseType != wiretypes.ResponsePayloadNotifyAck || len(frame.JSONResponse) != 0 {
				p.reject(w, "invalid notification acknowledgement")
				return
			}
		} else {
			if frame.ResponseType != wiretypes.ResponsePayloadJSONRPC ||
				json.Unmarshal(frame.JSONResponse, &response) != nil || response.JSONRPC != "2.0" ||
				!bytes.Equal(response.ID, request.ID) || len(response.Result) == 0 ||
				len(response.Error) != 0 || response.Method != "" {
				p.reject(w, "invalid terminal JSON-RPC result")
				return
			}
			if request.Method == "initialize" {
				var result struct {
					ProtocolVersion string `json:"protocolVersion"`
					ServerInfo      struct {
						Name    string `json:"name"`
						Version string `json:"version"`
					} `json:"serverInfo"`
				}
				if json.Unmarshal(response.Result, &result) != nil || result.ProtocolVersion == "" ||
					result.ServerInfo.Name == "" || result.ServerInfo.Version == "" {
					p.reject(w, "invalid initialize identity")
					return
				}
			}
		}
		p.responses = append(p.responses, frame)
		p.delivered = false
		p.next++
		p.notifications = 0
		if p.next == len(p.commands) {
			close(p.done)
		}
	}
	_, _ = w.Write([]byte(`{"status":"ok"}`))
}

func TestManagedPlaneSeparatesNotificationsFromTerminalResponses(t *testing.T) {
	const key, id = "test-key", "test-tunnel"
	p := newManagedPlane(t, key, id, []json.RawMessage{
		rpcCommand("first", `{"jsonrpc":"2.0","id":"rpc-first","method":"tools/list"}`),
		rpcCommand("second", `{"jsonrpc":"2.0","method":"notifications/initialized"}`),
	})
	exchange := func(method, suffix, shard, body string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, p.prefix+suffix, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+key)
		r.Header.Set("Accept", "application/json")
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Tunnel-Shard-Token", shard)
		w := httptest.NewRecorder()
		p.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("unexpected fixture HTTP status %d: %s", w.Code, w.Body.String())
		}
		return w
	}
	poll := func(want string) {
		t.Helper()
		var envelope wiretypes.PolledCommandEnvelope
		if err := json.Unmarshal(exchange(http.MethodGet, "/poll", "", "").Body.Bytes(), &envelope); err != nil {
			t.Fatal(err)
		}
		if want == "" {
			if len(envelope.Commands) != 0 {
				t.Fatal("unexpected command before terminal response")
			}
			return
		}
		var command wiretypes.RawJSONRPCPolledCommand
		if len(envelope.Commands) != 1 || json.Unmarshal(envelope.Commands[0], &command) != nil || command.RequestID != want {
			t.Fatalf("missing or incorrect command %s", want)
		}
	}
	p.mu.Lock()
	p.paused = true
	p.mu.Unlock()
	poll("")
	select {
	case <-p.firstPoll:
	default:
		t.Fatal("authenticated poll was not observed")
	}
	p.mu.Lock()
	p.paused = false
	p.mu.Unlock()
	poll("first")
	for range 3 {
		exchange(http.MethodPost, "/response", "first", `{"request_id":"first","resp_code":200,"resp_type":"jsonrpc_notify","resp_json":{"jsonrpc":"2.0","method":"notifications/message","params":{"level":"info","data":"test"}}}`)
		poll("")
	}
	exchange(http.MethodPost, "/response", "first", `{"request_id":"first","resp_code":200,"resp_type":"jsonrpc_response","resp_json":{"jsonrpc":"2.0","id":"rpc-first","result":{"tools":[]}}}`)
	poll("second")
	exchange(http.MethodPost, "/response", "second", `{"request_id":"second","resp_code":202,"resp_type":"notify_ack"}`)
	poll("")
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := p.WaitUntilIdle(ctx); err != nil {
		t.Fatal(err)
	}
	if len(p.terminalResponses(t)) != 2 {
		t.Fatal("notifications must not count as terminal results")
	}
	if err := p.enqueueAfterIdle([]json.RawMessage{
		rpcCommand("third", `{"jsonrpc":"2.0","id":"rpc-third","method":"tools/list"}`),
	}); err != nil {
		t.Fatal(err)
	}
	if err := p.enqueueAfterIdle([]json.RawMessage{rpcCommand("fourth", `{"jsonrpc":"2.0","id":"rpc-fourth","method":"tools/list"}`)}); err == nil {
		t.Fatal("accepted another batch while commands are pending")
	}
	poll("third")
	exchange(http.MethodPost, "/response", "third", `{"request_id":"third","resp_code":200,"resp_type":"jsonrpc_response","resp_json":{"jsonrpc":"2.0","id":"rpc-third","result":{"tools":[]}}}`)
	if err := p.WaitUntilIdle(ctx); err != nil {
		t.Fatal(err)
	}
	if len(p.terminalResponses(t)) != 3 {
		t.Fatal("second batch must preserve the earlier terminal evidence")
	}
}

func TestManagedPlaneRejectsInvalidResponseCorrelation(t *testing.T) {
	for _, tc := range []struct{ name, shard, body string }{
		{"wrong request", "first", `{"request_id":"wrong","resp_code":200,"resp_type":"jsonrpc_notify","resp_json":{"jsonrpc":"2.0","method":"notifications/message"}}`},
		{"wrong shard", "wrong", `{"request_id":"first","resp_code":200,"resp_type":"jsonrpc_notify","resp_json":{"jsonrpc":"2.0","method":"notifications/message"}}`},
		{"wrong rpc id", "first", `{"request_id":"first","resp_code":200,"resp_type":"jsonrpc_response","resp_json":{"jsonrpc":"2.0","id":"wrong","result":{}}}`},
		{"notification with id", "first", `{"request_id":"first","resp_code":200,"resp_type":"jsonrpc_notify","resp_json":{"jsonrpc":"2.0","id":"wrong","method":"notifications/message"}}`},
		{"terminal error", "first", `{"request_id":"first","resp_code":200,"resp_type":"jsonrpc_response","resp_json":{"jsonrpc":"2.0","id":"rpc-first","error":{"code":-32000,"message":"failure"}}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newManagedPlane(t, "test-key", "test-tunnel", []json.RawMessage{
				rpcCommand("first", `{"jsonrpc":"2.0","id":"rpc-first","method":"tools/list"}`),
			})
			request := func(method, suffix, body string) *httptest.ResponseRecorder {
				r := httptest.NewRequest(method, p.prefix+suffix, strings.NewReader(body))
				r.Header.Set("Authorization", "Bearer test-key")
				r.Header.Set("Accept", "application/json")
				r.Header.Set("Content-Type", "application/json")
				r.Header.Set("X-Tunnel-Shard-Token", tc.shard)
				w := httptest.NewRecorder()
				p.ServeHTTP(w, r)
				return w
			}
			if request(http.MethodGet, "/poll", "").Code != http.StatusOK {
				t.Fatal("poll failed")
			}
			if request(http.MethodPost, "/response", tc.body).Code != http.StatusBadRequest {
				t.Fatal("invalid response accepted")
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			if err := p.WaitUntilIdle(ctx); err == nil || errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("expected specific terminal rejection, got %v", err)
			}
			if len(p.responses) != 0 || p.next != 0 {
				t.Fatal("invalid response advanced terminal sequence")
			}
		})
	}
}
