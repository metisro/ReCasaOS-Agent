package fleet

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func testDispatchOptions() DispatchOptions {
	return DispatchOptions{
		MaxInFlight: 16, MaxBodyBytes: maxBody,
		RequestTimeout: time.Minute, SlowTimeout: 5 * time.Minute,
	}
}

func testHandler(_ context.Context, _ Request) (Response, error) {
	return Response{Status: http.StatusOK, Body: []byte(`{"ok":true}`)}, nil
}

func golden(t *testing.T, got any, want json.RawMessage) {
	t.Helper()
	data, err := json.Marshal(got)
	var a, b any
	if err != nil || json.Unmarshal(data, &a) != nil || json.Unmarshal(want, &b) != nil || !reflect.DeepEqual(a, b) {
		t.Error("frame differs from golden JSON")
	}
}

func TestFrameFixtures(t *testing.T) {
	data, err := os.ReadFile("../../testdata/fleet/frames.json")
	var f struct {
		Hello     json.RawMessage
		Exchanges []struct{ Request, Response json.RawMessage }
		Probe     []json.RawMessage `json:"probe_only_out_of_scope"`
	}
	if err != nil || json.Unmarshal(data, &f) != nil || len(f.Exchanges) != 4 || len(f.Probe) != 2 {
		t.Fatal("missing fixtures")
	}
	golden(t, hello{"hello", "fixture-arm64", "0.0.0-test"}, f.Hello)
	for _, x := range f.Exchanges {
		r, err := decodeRequest(x.Request)
		if err != nil {
			t.Fatal("valid request rejected")
		}
		golden(t, r, x.Request)
		var reply response
		if json.Unmarshal(x.Response, &reply) != nil || reply.Type != "res" || reply.ID != r.ID {
			t.Fatal("invalid reply")
		}
		golden(t, reply, x.Response)
	}
	for _, raw := range f.Probe {
		if _, err := decodeRequest(raw); err != ErrFrame {
			t.Error("probe accepted")
		}
	}
}

func TestFrameValidation(t *testing.T) {
	if label(strings.Repeat("x", 254)+"é") != strings.Repeat("x", 254) || label("a\xffb") != "ab" {
		t.Fatal("label clipping")
	}
	for _, input := range []string{
		`{"t":"ctl","id":"0000000000000001","op":"abort","body":"AA\n=="}`,
		`{"t":"ctl","id":"0000000000000001","op":"abort","body":[1,2]}`,
		`{"t":"ctl","id":"0000000000000001","op":"abort","body":"AA"}`,
		`{`, `{"t":"res"}`, `{"t":"req","method":"GET","path":"/","id":"bad"}`,
		`{"t":"unknown","id":"0000000000000001"}`,
		`{"t":"ctl","id":"0000000000000001","path":"/","op":"abort"}`,
		`{"t":"req","id":"0000000000000001","op":"abort"}`,
		`{"t":"req","id":"0000000000000001","method":"GET","path":"/","body":"_==="}`,
	} {
		if _, err := decodeRequest([]byte(input)); err != ErrFrame {
			t.Error("bad input accepted")
		}
	}
	r := Request{Type: "req", ID: "0000000000000001", Method: "POST", Path: "/x", Query: "a=b", Body: RequestBody(make([]byte, maxBody+1))}
	data, _ := json.Marshal(r)
	if _, err := decodeRequest(data); err != ErrFrame {
		t.Error("body limit")
	}
	r.Body = r.Body[:maxBody]
	data, _ = json.Marshal(r)
	if got, err := decodeRequest(data); err != nil || len(got.Body) != maxBody || got.Query != r.Query {
		t.Error("at-limit body rejected")
	}
}

func TestWebSocketHeaders(t *testing.T) {
	for _, raw := range [][]byte{{0x81, 128}, {0xc1, 0}, {9, 0}, {0x89, 126}, {0x81, 126, 0, 1}, {0x81, 127, 0, 0, 0, 0, 0, 0, 0, 1}, {0x81, 127, 128, 0, 0, 0, 0, 0, 0, 0}} {
		if _, _, _, err := readHeader(bytes.NewReader(raw)); err != ErrFrame {
			t.Error("unsafe header accepted")
		}
	}
	for _, raw := range [][]byte{{1}, {3, 237}, {3, 232, 0xff}} {
		if validClose(raw) {
			t.Error("bad close accepted")
		}
	}
}

// Decode small masked client frames independently of the member reader.
func clientFrame(t *testing.T, r io.Reader, op byte) []byte {
	t.Helper()
	var h [6]byte
	if _, err := io.ReadFull(r, h[:]); err != nil || h[0] != 128|op || h[1]&128 == 0 || h[1]&127 == 127 {
		t.Error("unexpected client frame")
		return nil
	}
	n := int(h[1] & 127)
	if n == 126 {
		n = int(h[2])<<8 | int(h[3])
		copy(h[2:], h[4:])
		if _, err := io.ReadFull(r, h[4:]); err != nil {
			t.Error("short mask")
			return nil
		}
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		t.Error("short payload")
		return nil
	}
	for i := range b {
		b[i] ^= h[2+i%4]
	}
	return b
}

func sessionMaster(t *testing.T, fn func(*tls.Conn)) *Tunnel {
	t.Helper()
	m := newMaster(t, false)
	m.serve(t, "master.example.invalid:443", func(req *http.Request, w io.Writer) {
		c := w.(*tls.Conn)
		c.SetDeadline(time.Now().Add(2 * time.Minute))
		io.WriteString(c, switching(req))
		golden(t, hello{"hello", "fixture-arm64", "0.0.0-test"}, clientFrame(t, c, textFrame))
		fn(c)
	})
	tunnel, err := m.dialer.dial(t.Context(), dialConfig(), m.id)
	if err != nil {
		t.Fatal("test dial failed")
	}
	return tunnel
}

func TestSessionHeartbeat(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		tunnel := sessionMaster(t, func(c *tls.Conn) {
			for i := 1; i <= 2; i++ {
				if len(clientFrame(t, c, ping)) != 0 || time.Since(start) != time.Duration(i)*30*time.Second {
					t.Error("incorrect ping cadence")
				}
				if i == 1 {
					c.Write([]byte{0x8a, 0})
				}
			}
			time.Sleep(time.Second)
			c.Write([]byte{0x88, 2, 3, 232})
			if !bytes.Equal(clientFrame(t, c, closeFrame), []byte{3, 232}) {
				t.Error("close response")
			}
		})
		if err := tunnel.Run(t.Context(), "fixture-arm64", "0.0.0-test", testDispatchOptions(), testHandler); err != nil {
			t.Error("pong did not extend read deadline")
		}
		if tunnel.Run(t.Context(), "a", "b", testDispatchOptions(), testHandler) != ErrSession {
			t.Error("second hello permitted")
		}
	})
}

func TestSessionSilentMaster(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		tunnel := sessionMaster(t, func(c *tls.Conn) { io.Copy(io.Discard, c) })
		if err := tunnel.Run(t.Context(), "fixture-arm64", "0.0.0-test", testDispatchOptions(), testHandler); err != ErrSession || time.Since(start) != time.Minute {
			t.Error("silent peer did not time out")
		}
	})
}

func TestSessionInterleaved(t *testing.T) {
	const id = "0000000000000001"
	tunnel := sessionMaster(t, func(c *tls.Conn) {
		req := []byte(`{"t":"req","id":"0000000000000001","method":"GET","path":"/v1/sys/os"}`)
		c.Write(append([]byte{1, 5}, req[:5]...))
		c.Write([]byte{0x89, 2, 0, 255})
		if !bytes.Equal(clientFrame(t, c, pong), []byte{0, 255}) {
			t.Error("pong did not echo ping")
		}
		c.Write(append([]byte{128, byte(len(req) - 5)}, req[5:]...))
		ctl := []byte(`{"t":"ctl","id":"0000000000000002","op":"swarm_join"}`)
		c.Write(append([]byte{129, byte(len(ctl))}, ctl...))
		seen := map[string]response{}
		for range 2 {
			var reply response
			if json.Unmarshal(clientFrame(t, c, textFrame), &reply) == nil {
				seen[reply.ID] = reply
			}
		}
		if refusal := seen["0000000000000002"]; refusal.Type != "res" || refusal.Status != 403 || !json.Valid(refusal.Body) {
			t.Error("missing correlated refusal")
		}
		if reply := seen[id]; reply.Status != http.StatusOK || string(reply.Body) != `{"ok":true}` {
			t.Error("missing correlated request response")
		}
		c.Write([]byte{0x88, 0})
		clientFrame(t, c, closeFrame)
	})
	calls := 0
	err := tunnel.Run(t.Context(), "fixture-arm64", "0.0.0-test", testDispatchOptions(), func(_ context.Context, r Request) (Response, error) {
		calls++
		if r.Type != "req" || r.ID != id || r.Path != "/v1/sys/os" {
			t.Error("unexpected request")
		}
		return testHandler(context.Background(), r)
	})
	if err != nil || calls != 1 {
		t.Error("incorrect session delivery")
	}
}

func TestSessionCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	tunnel := sessionMaster(t, func(c *tls.Conn) {
		cancel()
		if !bytes.Equal(clientFrame(t, c, closeFrame), []byte{3, 232}) {
			t.Error("cancellation did not send a normal close frame")
		}
	})
	if tunnel.Run(ctx, "fixture-arm64", "0.0.0-test", testDispatchOptions(), testHandler) != context.Canceled {
		t.Error("cancellation lost")
	}
}

func TestSessionReadyRunsAfterHello(t *testing.T) {
	tunnel := sessionMaster(t, func(c *tls.Conn) {
		c.Write([]byte{0x88, 0})
		clientFrame(t, c, closeFrame)
	})
	ready := 0
	err := tunnel.RunReady(t.Context(), "fixture-arm64", "0.0.0-test", testDispatchOptions(), func() error {
		ready++
		return nil
	}, testHandler)
	if err != nil || ready != 1 {
		t.Fatal("hello-ready callback did not run exactly once")
	}
}

func TestSessionInvalidFrames(t *testing.T) {
	for _, raw := range [][]byte{
		{0x82, 0},      // Binary.
		{0x80, 0},      // Unexpected continuation.
		{1, 0, 129, 0}, // New message inside another message.
		{0x88, 1, 1},   // Invalid close.
		{129, 1, 255},  // Invalid UTF-8.
		append([]byte{1, 1, 'x'}, binary.BigEndian.AppendUint64([]byte{128, 127}, maxMessage)...),
	} {
		tunnel := sessionMaster(t, func(c *tls.Conn) { c.Write(raw) })
		if tunnel.Run(t.Context(), "fixture-arm64", "0.0.0-test", testDispatchOptions(), testHandler) != ErrFrame {
			t.Error("malformed frame did not fail closed")
		}
	}
}

func TestSessionDispatchCorrelationAndSaturation(t *testing.T) {
	const first = "0000000000000001"
	const second = "0000000000000002"
	const third = "0000000000000003"
	release := map[string]chan struct{}{
		first: make(chan struct{}), second: make(chan struct{}),
	}
	started := make(chan string, 2)
	tunnel := sessionMaster(t, func(c *tls.Conn) {
		for _, id := range []string{first, second, third} {
			frame := []byte(`{"t":"req","id":"` + id + `","method":"GET","path":"/"}`)
			if _, err := c.Write(append([]byte{0x81, byte(len(frame))}, frame...)); err != nil {
				t.Error("write request")
				return
			}
		}
		var saturated response
		if json.Unmarshal(clientFrame(t, c, textFrame), &saturated) != nil || saturated.ID != third || saturated.Status != http.StatusServiceUnavailable {
			t.Error("saturated request was not rejected with its own ID")
			return
		}
		close(release[second])
		var secondReply response
		if json.Unmarshal(clientFrame(t, c, textFrame), &secondReply) != nil || secondReply.ID != second || secondReply.Status != http.StatusOK || string(secondReply.Body) != "payload-"+second {
			t.Error("second request did not complete first with matching ID and payload")
		}
		close(release[first])
		var firstReply response
		if json.Unmarshal(clientFrame(t, c, textFrame), &firstReply) != nil || firstReply.ID != first || firstReply.Status != http.StatusOK || string(firstReply.Body) != "payload-"+first {
			t.Error("first request response correlation or payload failed")
		}
		c.Write([]byte{0x88, 0})
		clientFrame(t, c, closeFrame)
	})
	options := testDispatchOptions()
	options.MaxInFlight = 2
	err := tunnel.Run(t.Context(), "fixture-arm64", "0.0.0-test", options, func(ctx context.Context, req Request) (Response, error) {
		started <- req.ID
		select {
		case <-release[req.ID]:
			return Response{Status: http.StatusOK, Body: []byte("payload-" + req.ID)}, nil
		case <-ctx.Done():
			return Response{}, ctx.Err()
		}
	})
	if err != nil {
		t.Fatal("concurrent session failed")
	}
	if a, b := <-started, <-started; (a != first && a != second) || (b != first && b != second) || a == b {
		t.Fatal("unexpected concurrent handler calls")
	}
}

func TestSessionBodyLimitAndHandlerTimeout(t *testing.T) {
	t.Run("body limit before handler", func(t *testing.T) {
		tunnel := sessionMaster(t, func(c *tls.Conn) {
			frame := []byte(`{"t":"req","id":"0000000000000001","method":"POST","path":"/","body":"YWJjZA=="}`)
			c.Write(append([]byte{0x81, byte(len(frame))}, frame...))
			var reply response
			if json.Unmarshal(clientFrame(t, c, textFrame), &reply) != nil || reply.Status != http.StatusRequestEntityTooLarge {
				t.Error("over-limit body was not rejected")
			}
			c.Write([]byte{0x88, 0})
			clientFrame(t, c, closeFrame)
		})
		options := testDispatchOptions()
		options.MaxBodyBytes = 3
		calls := 0
		err := tunnel.Run(t.Context(), "fixture-arm64", "0.0.0-test", options, func(context.Context, Request) (Response, error) {
			calls++
			return testHandler(context.Background(), Request{})
		})
		if err != nil || calls != 0 {
			t.Fatal("body reached handler or session failed")
		}
	})

	t.Run("handler timeout", func(t *testing.T) {
		tunnel := sessionMaster(t, func(c *tls.Conn) {
			frame := []byte(`{"t":"req","id":"0000000000000001","method":"GET","path":"/"}`)
			c.Write(append([]byte{0x81, byte(len(frame))}, frame...))
			var reply response
			if json.Unmarshal(clientFrame(t, c, textFrame), &reply) != nil || reply.Status != http.StatusGatewayTimeout || reply.ID != "0000000000000001" {
				t.Error("timeout response was not correlated")
			}
			c.Write([]byte{0x88, 0})
			clientFrame(t, c, closeFrame)
		})
		options := testDispatchOptions()
		options.RequestTimeout = 20 * time.Millisecond
		err := tunnel.Run(t.Context(), "fixture-arm64", "0.0.0-test", options, func(ctx context.Context, _ Request) (Response, error) {
			<-ctx.Done()
			return Response{}, ctx.Err()
		})
		if err != nil {
			t.Fatal("timed out handler ended session")
		}
	})
}

func TestSessionExtendedLengths(t *testing.T) {
	tunnel := sessionMaster(t, func(c *tls.Conn) {
		for _, n := range []int{126, 65535, 65536} {
			payload := []byte(`{"t":"req","id":"0000000000000001","method":"GET","path":"/"}`)
			payload = append(payload, bytes.Repeat([]byte{' '}, n-len(payload))...)
			var header []byte
			if n <= 65535 {
				header = binary.BigEndian.AppendUint16([]byte{129, 126}, uint16(n))
			} else {
				header = binary.BigEndian.AppendUint64([]byte{129, 127}, uint64(n))
			}
			c.Write(header)
			c.Write(payload)
		}
		for range 3 {
			clientFrame(t, c, textFrame)
		}
		c.Write([]byte{0x88, 0})
		clientFrame(t, c, closeFrame)
	})
	var calls atomic.Int32
	err := tunnel.Run(t.Context(), "fixture-arm64", "0.0.0-test", testDispatchOptions(), func(context.Context, Request) (Response, error) {
		calls.Add(1)
		return testHandler(context.Background(), Request{})
	})
	if err != nil || calls.Load() != 3 {
		t.Fatal("extended payload lost")
	}
}

func TestUnambiguousRequestFields(t *testing.T) {
	const prefix = `{"t":"req","id":"0000000000000001","method":"GET","path":"/v1/sys/os",`
	for _, suffix := range []string{
		`"id":"0000000000000002"}`, `"Method":"GET"}`, `"p\u0061th":"/v1/sys/os"}`, `"body":"AA==","body":""}`,
		`"headers":{"Accept":"text/plain","accept":"application/json"}}`, `"headers":{"Accept":null}}`,
		`"headers":{"a":"x","b":"x","c":"x"}}`, `"headers":[]}`, `"headers":null}`, `"op":""}`,
		`"query":null}`, `"query":"ok"}{}`, `"unknown":1}`, `"query":"` + strings.Repeat("x", 16385) + `"}`,
	} {
		if _, err := decodeRequest([]byte(prefix + suffix)); err != ErrFrame {
			t.Error("ambiguous request accepted")
		}
	}
	if _, err := decodeRequest([]byte(prefix + `"headers":{"Accept":"text/plain","Content-Type":"application/json"}}`)); err != nil {
		t.Fatal("valid header pair refused")
	}
}
