package remoteconn

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"time"
)

// Bridge forwards one bounded MCP message at a time to the existing stateless
// HTTPS endpoint. There is no model call, replay, retry, DB, listener or queue.
func Bridge(ctx context.Context, path string, in io.Reader, out io.Writer) error {
	c, token, e := Load(path)
	if e != nil {
		return e
	}
	client, e := Client(c)
	if e != nil {
		return e
	}
	defer client.CloseIdleConnections()
	return bridge(ctx, client, c.Endpoint, token, c.Expires, in, out)
}

func bridge(ctx context.Context, client *http.Client, endpoint, token string, expires time.Time, in io.Reader, out io.Writer) error {
	s := bufio.NewScanner(in)
	s.Buffer(make([]byte, 8192), 256<<10)
	version := ""
	for s.Scan() {
		line := s.Bytes()
		var message struct {
			JSONRPC string          `json:"jsonrpc"`
			ID      json.RawMessage `json:"id"`
			Method  string          `json:"method"`
		}
		if len(line) == 0 {
			continue
		}
		if json.Unmarshal(line, &message) != nil || message.JSONRPC != "2.0" || message.Method == "" {
			return failure("E_MCP_MESSAGE")
		}
		work, cancel := context.WithTimeout(ctx, 12*time.Second)
		if expires.Before(time.Now().Add(12 * time.Second)) {
			cancel()
			work, cancel = context.WithDeadline(ctx, expires)
		}
		r, e := http.NewRequestWithContext(work, "POST", endpoint, bytes.NewReader(line))
		if e != nil {
			cancel()
			return failure("E_ENDPOINT")
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Accept", "application/json, text/event-stream")
		r.Header.Set("Authorization", "Bearer "+token)
		if version != "" {
			r.Header.Set("MCP-Protocol-Version", version)
		}
		response, e := client.Do(r)
		var body []byte
		status := 0
		if e == nil {
			status = response.StatusCode
			body, e = io.ReadAll(io.LimitReader(response.Body, (1<<20)+1))
			response.Body.Close()
		}
		cancel()
		if e != nil || status < 200 || status >= 300 || len(body) > 1<<20 || bytes.Contains(body, []byte(token)) {
			if len(message.ID) == 0 {
				// A notification has no reply; a failed one is dropped and the
				// session continues. It is not retried.
				continue
			}
			payload, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": message.ID, "error": map[string]any{"code": -32001, "message": "Remote request failed; outcome may be unknown. No automatic retry."}})
			if _, e = out.Write(append(payload, '\n')); e != nil {
				return failure("E_STDOUT")
			}
			continue
		}
		if len(message.ID) == 0 {
			continue
		}
		var reply struct {
			JSONRPC string          `json:"jsonrpc"`
			ID      json.RawMessage `json:"id"`
			Result  struct {
				Protocol string `json:"protocolVersion"`
			} `json:"result"`
		}
		if json.Unmarshal(body, &reply) != nil || reply.JSONRPC != "2.0" || !bytes.Equal(bytes.TrimSpace(reply.ID), bytes.TrimSpace(message.ID)) {
			return failure("E_REMOTE_PROTOCOL")
		}
		if message.Method == "initialize" {
			if len(reply.Result.Protocol) != 10 {
				return failure("E_PROTOCOL_VERSION")
			}
			version = reply.Result.Protocol
		}
		if _, e = out.Write(append(body, '\n')); e != nil {
			return failure("E_STDOUT")
		}
	}
	if s.Err() != nil {
		return failure("E_MCP_INPUT_BOUND")
	}
	return nil
}
