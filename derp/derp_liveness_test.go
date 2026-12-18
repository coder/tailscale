// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package derp

import (
	"bufio"
	"context"
	"expvar"
	"net"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/tstest"
	"tailscale.com/tstime"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
)

// recvWait bounds every wait in these tests in real time. Nothing asserts
// on it. It only stops a broken test from hanging.
const recvWait = 10 * time.Second

type livenessTest struct {
	ts     *testServer
	clk    *testClock
	closes chan SilentClose
}

// testClock is a fake clock that counts the send loops' tickers in use and
// can run a function before each Advance.
type testClock struct {
	*tstest.Clock
	tickers       atomic.Int64
	beforeAdvance func()
}

func (c *testClock) NewTicker(d time.Duration) (tstime.TickerController, <-chan time.Time) {
	tc, ch := c.Clock.NewTicker(d)
	// On Linux each client also has a ticker for TCP statistics, and only
	// when the kernel reports them. Counting by caller leaves it out.
	if !calledFromSendLoop() {
		return tc, ch
	}
	c.tickers.Add(1)
	return &countedTicker{TickerController: tc, clock: c}, ch
}

// calledFromSendLoop reports whether sclient.sendLoop called the caller of
// this function.
func calledFromSendLoop() bool {
	var pcs [1]uintptr
	if runtime.Callers(3, pcs[:]) == 0 {
		return false
	}
	frame, _ := runtime.CallersFrames(pcs[:]).Next()
	return strings.HasSuffix(frame.Function, ".(*sclient).sendLoop")
}

func (c *testClock) Advance(d time.Duration) time.Time {
	c.beforeAdvance()
	return c.Clock.Advance(d)
}

type countedTicker struct {
	tstime.TickerController
	clock *testClock
	once  sync.Once
}

func (tc *countedTicker) Stop() {
	tc.once.Do(func() { tc.clock.tickers.Add(-1) })
	tc.TickerController.Stop()
}

func newLivenessTest(t *testing.T, cfg ClientLiveness) *livenessTest {
	t.Helper()
	setLivenessJitter(t, 0)

	lt := &livenessTest{
		clk:    &testClock{Clock: tstest.NewClock(tstest.ClockOpts{Start: time.Unix(1_000_000, 0)})},
		closes: make(chan SilentClose, 8),
	}
	// A client's send loop creates its tickers shortly after the client
	// connects. A ticker created after the clock has moved counts from
	// the new time, and the tick the test waits for would never come.
	lt.clk.beforeAdvance = func() { lt.waitTickers(t) }
	cfg.OnSilentClose = func(e SilentClose) { lt.closes <- e }
	lt.ts = newTestServerWithSetup(t, context.Background(), func(s *Server) {
		s.clock = lt.clk
		if err := s.SetClientLiveness(cfg); err != nil {
			t.Fatal(err)
		}
	})
	t.Cleanup(func() { lt.ts.close(t) })
	return lt
}

// waitTickers waits until the send loop of every connected client has its
// tickers.
func (lt *livenessTest) waitTickers(t *testing.T) {
	t.Helper()
	want := func() (n int64) {
		s := lt.ts.s
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, set := range s.clients {
			set.ForeachClient(func(c *sclient) {
				n++ // keep-alive
				if s.liveness.PingInterval > 0 && c.checksLiveness() {
					n++
				}
			})
		}
		return n
	}
	deadline := time.Now().Add(recvWait)
	for {
		got, want := lt.clk.tickers.Load(), want()
		if got == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("tickers in use = %d; want %d", got, want)
		}
		time.Sleep(time.Millisecond)
	}
}

func setLivenessJitter(t *testing.T, d time.Duration) {
	t.Helper()
	old := livenessJitter
	livenessJitter = func(time.Duration) time.Duration { return d }
	t.Cleanup(func() { livenessJitter = old })
}

func (lt *livenessTest) silentCloses(reason SilentCloseReason) int64 {
	return lt.ts.s.silentCloses.Get(string(reason)).Value()
}

func (lt *livenessTest) wantNoSilentClose(t *testing.T) {
	t.Helper()
	select {
	case e := <-lt.closes:
		t.Fatalf("unexpected silent close: %+v", e)
	default:
	}
	for _, reason := range []SilentCloseReason{SilentCloseSilence, SilentCloseProbe} {
		if n := lt.silentCloses(reason); n != 0 {
			t.Fatalf("silent closes for %q = %d; want 0", reason, n)
		}
	}
}

func (lt *livenessTest) wantSilentClose(t *testing.T) SilentClose {
	t.Helper()
	select {
	case e := <-lt.closes:
		return e
	case <-time.After(recvWait):
		t.Fatal("timed out waiting for a silent close")
		return SilentClose{}
	}
}

// newPingClient connects a client under the given key. The client does not
// answer pings by itself: the test decides whether to send a pong.
func newPingClient(t *testing.T, ts *testServer, name string, priv key.NodePrivate, opts ...ClientOpt) *testClient {
	t.Helper()
	nc, err := net.Dial("tcp", ts.ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	ts.addKeyName(priv.Public(), name)
	brw := bufio.NewReadWriter(bufio.NewReader(nc), bufio.NewWriter(nc))
	c, err := NewClient(priv, nc, brw, logger.WithPrefix(t.Logf, "client-"+name+": "), opts...)
	if err != nil {
		t.Fatal(err)
	}
	waitConnect(t, c)
	tc := &testClient{name: name, nc: nc, c: c, ts: ts, pub: priv.Public()}
	ts.addTestClient(tc)
	return tc
}

func newAckingClient(t *testing.T, ts *testServer, name string) *testClient {
	t.Helper()
	return newPingClient(t, ts, name, key.NewNode(), CanAckPings(true))
}

// recvPing returns the next ping. It also returns how many keep-alive
// frames arrived before it.
func recvPing(t *testing.T, c *testClient) (ping PingMessage, keepAlives int) {
	t.Helper()
	for {
		m, err := c.c.recvTimeout(recvWait)
		if err != nil {
			t.Fatalf("%s: waiting for a ping: %v", c.name, err)
		}
		switch m := m.(type) {
		case PingMessage:
			return m, keepAlives
		case KeepAliveMessage:
			keepAlives++
		default:
			t.Fatalf("%s: waiting for a ping: got %T", c.name, m)
		}
	}
}

func recvKeepAlive(t *testing.T, c *testClient) {
	t.Helper()
	m, err := c.c.recvTimeout(recvWait)
	if err != nil {
		t.Fatalf("%s: waiting for a keep-alive: %v", c.name, err)
	}
	if _, ok := m.(KeepAliveMessage); !ok {
		t.Fatalf("%s: waiting for a keep-alive: got %T", c.name, m)
	}
}

func wantConnClosed(t *testing.T, c *testClient) {
	t.Helper()
	for {
		m, err := c.c.recvTimeout(recvWait)
		if err != nil {
			if strings.Contains(err.Error(), "timeout") {
				t.Fatalf("%s: connection still open: %v", c.name, err)
			}
			return
		}
		if _, ok := m.(KeepAliveMessage); !ok {
			t.Fatalf("%s: waiting for the close: got %T", c.name, m)
		}
	}
}

func waitExpvar(t *testing.T, name string, v *expvar.Int, want int64) {
	t.Helper()
	deadline := time.Now().Add(recvWait)
	for v.Value() != want {
		if time.Now().After(deadline) {
			t.Fatalf("%s = %d; want %d", name, v.Value(), want)
		}
		time.Sleep(time.Millisecond)
	}
}

// answerPings advances the clock by interval the given number of times and
// answers the ping of each tick.
func (lt *livenessTest) answerPings(t *testing.T, c *testClient, interval time.Duration, times int) {
	t.Helper()
	for range times {
		want := lt.ts.s.gotPong.Value() + 1
		lt.clk.Advance(interval)
		ping, _ := recvPing(t, c)
		if err := c.c.SendPong(ping); err != nil {
			t.Fatal(err)
		}
		waitExpvar(t, "got_pong", &lt.ts.s.gotPong, want)
	}
}

func TestLivenessHealthyIdleClientIsKept(t *testing.T) {
	lt := newLivenessTest(t, ClientLiveness{PingInterval: 10 * time.Second, ReadTimeout: 25 * time.Second})
	c := newAckingClient(t, lt.ts, "agent")

	lt.answerPings(t, c, 10*time.Second, 30)

	lt.wantNoSilentClose(t)
	if got := lt.ts.s.sentPing.Value(); got != 30 {
		t.Errorf("sent_ping = %d; want 30", got)
	}
}

func TestLivenessOnlyFirstTickIsDelayed(t *testing.T) {
	lt := newLivenessTest(t, ClientLiveness{PingInterval: 10 * time.Second, ReadTimeout: 25 * time.Second})
	setLivenessJitter(t, 3*time.Second)
	c := newAckingClient(t, lt.ts, "agent")

	lt.answerPings(t, c, 13*time.Second, 1)
	lt.answerPings(t, c, 10*time.Second, 3)

	lt.wantNoSilentClose(t)
}

func TestLivenessSilentClientIsClosed(t *testing.T) {
	tests := []struct {
		name          string
		interval      time.Duration
		timeout       time.Duration
		wantPings     int // unanswered pings before the close
		wantSilentFor time.Duration
	}{
		{"10sAnd25s", 10 * time.Second, 25 * time.Second, 2, 30 * time.Second},
		{"5sAnd12s", 5 * time.Second, 12 * time.Second, 2, 15 * time.Second},
		{"TimeoutIsTwoIntervals", 10 * time.Second, 20 * time.Second, 1, 20 * time.Second},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lt := newLivenessTest(t, ClientLiveness{PingInterval: tt.interval, ReadTimeout: tt.timeout})
			w := newTestWatcher(t, lt.ts, "watcher")
			w.wantPresent(t, w.pub)
			c := newAckingClient(t, lt.ts, "agent")
			w.wantPresent(t, c.pub)

			lt.answerPings(t, c, tt.interval, 2)
			lastHeard := lt.clk.Now()

			for range tt.wantPings {
				lt.clk.Advance(tt.interval)
				recvPing(t, c)
			}
			lt.clk.Advance(tt.interval)

			got := lt.wantSilentClose(t)
			if got.Key != c.pub {
				t.Errorf("Key = %v; want %v", got.Key, c.pub)
			}
			if got.Reason != SilentCloseSilence {
				t.Errorf("Reason = %q; want %q", got.Reason, SilentCloseSilence)
			}
			if got.SilentFor != tt.wantSilentFor {
				t.Errorf("SilentFor = %v; want %v", got.SilentFor, tt.wantSilentFor)
			}
			if !strings.HasPrefix(got.RemoteAddr, "test-client-") {
				t.Errorf("RemoteAddr = %q; want the address the server was given", got.RemoteAddr)
			}
			if d := lt.clk.Now().Sub(lastHeard); d != tt.wantSilentFor {
				t.Errorf("closed %v after the last frame; want %v", d, tt.wantSilentFor)
			}
			wantConnClosed(t, c)
			w.wantGone(t, c.pub)
			if n := lt.silentCloses(SilentCloseSilence); n != 1 {
				t.Errorf("silent closes = %d; want 1", n)
			}
		})
	}
}

func TestLivenessAnyFrameCountsAsAlive(t *testing.T) {
	lt := newLivenessTest(t, ClientLiveness{PingInterval: 10 * time.Second, ReadTimeout: 25 * time.Second})
	c := newAckingClient(t, lt.ts, "agent")
	peer := newRegularClient(t, lt.ts, "peer")

	// The agent sends a packet every 5 seconds and never answers a ping.
	for i := 1; i <= 24; i++ {
		lt.clk.Advance(5 * time.Second)
		if i%2 == 0 {
			recvPing(t, c)
		}
		if err := c.c.Send(peer.pub, []byte("hello")); err != nil {
			t.Fatal(err)
		}
		for {
			m, err := peer.c.recvTimeout(recvWait)
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := m.(ReceivedPacket); ok {
				break
			}
		}
	}

	lt.wantNoSilentClose(t)
}

func TestLivenessClientsThatAreNotChecked(t *testing.T) {
	on := ClientLiveness{PingInterval: 10 * time.Second, ReadTimeout: 25 * time.Second}
	tests := []struct {
		name    string
		cfg     ClientLiveness
		connect func(t *testing.T, ts *testServer) *testClient
	}{
		{
			name: "ClientDoesNotAnswerPings",
			cfg:  on,
			connect: func(t *testing.T, ts *testServer) *testClient {
				return newRegularClient(t, ts, "plain")
			},
		},
		{
			name: "MeshPeer",
			cfg:  on,
			connect: func(t *testing.T, ts *testServer) *testClient {
				return newPingClient(t, ts, "mesh", key.NewNode(), MeshKey("mesh-key"), CanAckPings(true))
			},
		},
		{
			name: "CheckTurnedOff",
			cfg:  ClientLiveness{},
			connect: func(t *testing.T, ts *testServer) *testClient {
				return newAckingClient(t, ts, "agent")
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lt := newLivenessTest(t, tt.cfg)
			c := tt.connect(t, lt.ts)

			// The client sends nothing for 140 seconds. Each advance crosses
			// one keep-alive, which shows the connection is still open.
			for range 2 {
				lt.clk.Advance(70 * time.Second)
				recvKeepAlive(t, c)
			}

			lt.wantNoSilentClose(t)
			if got := lt.ts.s.sentPing.Value(); got != 0 {
				t.Errorf("sent_ping = %d; want 0", got)
			}
		})
	}
}

func TestLivenessPongIsReadAndDropped(t *testing.T) {
	lt := newLivenessTest(t, ClientLiveness{PingInterval: 10 * time.Second, ReadTimeout: 25 * time.Second})
	c := newAckingClient(t, lt.ts, "agent")

	if err := c.c.SendPong([8]byte{1}); err != nil {
		t.Fatal(err)
	}
	waitExpvar(t, "got_pong", &lt.ts.s.gotPong, 1)

	bw := bufio.NewWriter(c.nc)
	for i, body := range [][]byte{make([]byte, 3), make([]byte, 12)} {
		if err := writeFrame(bw, framePong, body); err != nil {
			t.Fatal(err)
		}
		waitExpvar(t, "got_pong", &lt.ts.s.gotPong, int64(i)+2)
	}

	lt.answerPings(t, c, 10*time.Second, 1)
	lt.wantNoSilentClose(t)
}

func TestLivenessKeepAliveIsStillSent(t *testing.T) {
	lt := newLivenessTest(t, ClientLiveness{PingInterval: 10 * time.Second, ReadTimeout: 25 * time.Second})
	c := newAckingClient(t, lt.ts, "agent")

	keepAlives := 0
	for i := range 7 {
		lt.clk.Advance(10 * time.Second)
		ping, n := recvPing(t, c)
		keepAlives += n
		if err := c.c.SendPong(ping); err != nil {
			t.Fatal(err)
		}
		waitExpvar(t, "got_pong", &lt.ts.s.gotPong, int64(i)+1)
	}
	if keepAlives == 0 {
		// The keep-alive of this tick was written after the ping.
		recvKeepAlive(t, c)
	}
}

func TestLivenessOldConnectionOfReconnectedClient(t *testing.T) {
	lt := newLivenessTest(t, ClientLiveness{PingInterval: 10 * time.Second, ReadTimeout: 25 * time.Second})
	priv := key.NewNode()
	old := newPingClient(t, lt.ts, "old", priv, CanAckPings(true))
	lt.answerPings(t, old, 10*time.Second, 2)

	// The old connection goes silent and the client connects again.
	fresh := newPingClient(t, lt.ts, "fresh", priv, CanAckPings(true))
	waitExpvar(t, "dup_client_keys", &lt.ts.s.dupClientKeys, 1)

	for range 2 {
		want := lt.ts.s.gotPong.Value() + 1
		lt.clk.Advance(10 * time.Second)
		recvPing(t, old)
		ping, _ := recvPing(t, fresh)
		if err := fresh.c.SendPong(ping); err != nil {
			t.Fatal(err)
		}
		waitExpvar(t, "got_pong", &lt.ts.s.gotPong, want)
	}
	lt.clk.Advance(10 * time.Second)

	got := lt.wantSilentClose(t)
	if got.Key != priv.Public() || got.SilentFor != 30*time.Second {
		t.Errorf("silent close = %+v; want the old connection after 30s", got)
	}
	wantConnClosed(t, old)
	waitExpvar(t, "dup_client_keys", &lt.ts.s.dupClientKeys, 0)

	want := lt.ts.s.gotPong.Value() + 1
	ping, _ := recvPing(t, fresh)
	if err := fresh.c.SendPong(ping); err != nil {
		t.Fatal(err)
	}
	waitExpvar(t, "got_pong", &lt.ts.s.gotPong, want)
	lt.answerPings(t, fresh, 10*time.Second, 1)
	if n := lt.silentCloses(SilentCloseSilence); n != 1 {
		t.Errorf("silent closes = %d; want 1", n)
	}
}

func TestLivenessPongsDoNotChangeActiveDuplicate(t *testing.T) {
	tests := []struct {
		name   string
		policy dupPolicy
	}{
		{"LastWriterIsActive", lastWriterIsActive},
		{"DisableFighters", disableFighters},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lt := newLivenessTest(t, ClientLiveness{PingInterval: 10 * time.Second, ReadTimeout: 25 * time.Second})
			lt.ts.s.dupPolicy = tt.policy
			peer := newRegularClient(t, lt.ts, "peer")
			priv := key.NewNode()
			first := newPingClient(t, lt.ts, "first", priv, CanAckPings(true))
			second := newPingClient(t, lt.ts, "second", priv, CanAckPings(true))
			waitExpvar(t, "dup_client_keys", &lt.ts.s.dupClientKeys, 1)

			// Both connections are alive and answer every ping. The first
			// one answers last each time.
			for range 3 {
				lt.clk.Advance(10 * time.Second)
				for _, c := range []*testClient{second, first} {
					want := lt.ts.s.gotPong.Value() + 1
					ping, _ := recvPing(t, c)
					if err := c.c.SendPong(ping); err != nil {
						t.Fatal(err)
					}
					waitExpvar(t, "got_pong", &lt.ts.s.gotPong, want)
				}
			}
			lt.wantNoSilentClose(t)

			// A packet for the key still goes to the connection that
			// connected last.
			if err := peer.c.Send(priv.Public(), []byte("hello")); err != nil {
				t.Fatal(err)
			}
			m, err := second.c.recvTimeout(recvWait)
			if err != nil {
				t.Fatalf("second: waiting for the packet: %v", err)
			}
			if pkt, ok := m.(ReceivedPacket); !ok || string(pkt.Data) != "hello" {
				t.Fatalf("second: got %T %v; want the packet", m, m)
			}
		})
	}
}

func TestLivenessLateTick(t *testing.T) {
	cfg := ClientLiveness{PingInterval: 10 * time.Second, ReadTimeout: 25 * time.Second}

	t.Run("HealthyClientIsKeptAfterServerPause", func(t *testing.T) {
		lt := newLivenessTest(t, cfg)
		c := newAckingClient(t, lt.ts, "agent")
		lt.answerPings(t, c, 10*time.Second, 2)

		// No tick runs for 40 seconds, as if the server was paused.
		lt.answerPings(t, c, 40*time.Second, 1)
		lt.answerPings(t, c, 10*time.Second, 2)

		lt.wantNoSilentClose(t)
	})

	t.Run("SilenceIsCountedFromTheLateTick", func(t *testing.T) {
		lt := newLivenessTest(t, cfg)
		c := newAckingClient(t, lt.ts, "agent")
		lt.answerPings(t, c, 10*time.Second, 2)

		lt.clk.Advance(40 * time.Second)
		recvPing(t, c)
		lateTick := lt.clk.Now()
		for range 2 {
			lt.clk.Advance(10 * time.Second)
			recvPing(t, c)
		}
		lt.clk.Advance(10 * time.Second)

		got := lt.wantSilentClose(t)
		if got.SilentFor != 30*time.Second {
			t.Errorf("SilentFor = %v; want 30s", got.SilentFor)
		}
		if d := lt.clk.Now().Sub(lateTick); d != 30*time.Second {
			t.Errorf("closed %v after the late tick; want 30s", d)
		}
	})

	t.Run("ShortDelayIsNotLate", func(t *testing.T) {
		lt := newLivenessTest(t, cfg)
		c := newAckingClient(t, lt.ts, "agent")
		lt.answerPings(t, c, 10*time.Second, 2)
		lastHeard := lt.clk.Now()

		// The tick due after 10 seconds runs after 15.
		lt.clk.Advance(15 * time.Second)
		recvPing(t, c)
		lt.clk.Advance(5 * time.Second)
		recvPing(t, c)
		lt.clk.Advance(10 * time.Second)

		got := lt.wantSilentClose(t)
		if got.SilentFor != 30*time.Second {
			t.Errorf("SilentFor = %v; want 30s", got.SilentFor)
		}
		if d := lt.clk.Now().Sub(lastHeard); d != 30*time.Second {
			t.Errorf("closed %v after the last frame; want 30s", d)
		}
	})
}

func TestLivenessCleanCloseIsNotReported(t *testing.T) {
	lt := newLivenessTest(t, ClientLiveness{PingInterval: 10 * time.Second, ReadTimeout: 25 * time.Second})
	w := newTestWatcher(t, lt.ts, "watcher")
	w.wantPresent(t, w.pub)
	c := newAckingClient(t, lt.ts, "agent")
	w.wantPresent(t, c.pub)
	lt.answerPings(t, c, 10*time.Second, 1)

	c.close(t)
	w.wantGone(t, c.pub)

	lt.wantNoSilentClose(t)
}

func TestLivenessIdleClientIsPingedBeforeItCanBeClosed(t *testing.T) {
	// The shortest read timeout the server accepts, and the longest delay
	// of the first tick.
	const interval = 10 * time.Second
	lt := newLivenessTest(t, ClientLiveness{PingInterval: interval, ReadTimeout: 2 * interval})
	setLivenessJitter(t, interval-1)
	c := newAckingClient(t, lt.ts, "agent")

	// The client sends nothing until the server's first ping.
	lt.answerPings(t, c, 2*interval-1, 1)
	lt.answerPings(t, c, interval, 3)

	lt.wantNoSilentClose(t)
}

// blockingFwd stands in for the link to another server that has stopped
// answering. ForwardPacket does not return until release is closed.
type blockingFwd struct {
	entered chan struct{}
	release chan struct{}
}

func newBlockingFwd() *blockingFwd {
	return &blockingFwd{entered: make(chan struct{}, 1), release: make(chan struct{})}
}

func (f *blockingFwd) ForwardPacket(src, dst key.NodePublic, payload []byte) error {
	f.entered <- struct{}{}
	<-f.release
	return nil
}

func (f *blockingFwd) String() string { return "blocking" }

// blockReader makes the server's reader for c wait inside a frame handler
// until the returned function is called.
func (lt *livenessTest) blockReader(t *testing.T, c *testClient) (unblock func()) {
	t.Helper()
	fwd := newBlockingFwd()
	elsewhere := key.NewNode().Public()
	lt.ts.s.AddPacketForwarder(elsewhere, fwd)
	if err := c.c.Send(elsewhere, []byte("hello")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-fwd.entered:
	case <-time.After(recvWait):
		t.Fatal("timed out waiting for the server to forward the packet")
	}
	// Without this a failed test would wait forever for the server to
	// shut down.
	release := sync.OnceFunc(func() { close(fwd.release) })
	t.Cleanup(release)
	return func() {
		release()
		lt.waitReadersIdle(t)
	}
}

// waitReadersIdle waits until no reader on the server is inside a frame
// handler.
func (lt *livenessTest) waitReadersIdle(t *testing.T) {
	t.Helper()
	idle := func() bool {
		s := lt.ts.s
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, set := range s.clients {
			busy := false
			set.ForeachClient(func(c *sclient) {
				if c.handlingFrame.Load() != 0 {
					busy = true
				}
			})
			if busy {
				return false
			}
		}
		return true
	}
	deadline := time.Now().Add(recvWait)
	for !idle() {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for the server's readers")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestLivenessBlockedReader(t *testing.T) {
	cfg := ClientLiveness{PingInterval: 10 * time.Second, ReadTimeout: 25 * time.Second}

	t.Run("HealthyClientIsKept", func(t *testing.T) {
		lt := newLivenessTest(t, cfg)
		c := newAckingClient(t, lt.ts, "agent")
		unblock := lt.blockReader(t, c)

		// The client answers every ping for 40 seconds. The server reads
		// none of the answers, because its reader is waiting on another
		// server.
		for range 4 {
			lt.clk.Advance(10 * time.Second)
			ping, _ := recvPing(t, c)
			if err := c.c.SendPong(ping); err != nil {
				t.Fatal(err)
			}
		}
		lt.wantNoSilentClose(t)
		if got := lt.ts.s.gotPong.Value(); got != 0 {
			t.Fatalf("got_pong = %d; want 0 while the reader is blocked", got)
		}

		unblock()
		waitExpvar(t, "got_pong", &lt.ts.s.gotPong, 4)
		lt.answerPings(t, c, 10*time.Second, 3)
		lt.wantNoSilentClose(t)
	})

	t.Run("DeadClientIsClosedAfterTheReaderReturns", func(t *testing.T) {
		lt := newLivenessTest(t, cfg)
		c := newAckingClient(t, lt.ts, "agent")
		unblock := lt.blockReader(t, c)

		// The client is gone and answers nothing. The reader is blocked
		// for 40 seconds, so the server cannot tell yet.
		for range 4 {
			lt.clk.Advance(10 * time.Second)
			recvPing(t, c)
		}
		lt.wantNoSilentClose(t)
		unblock()
		readerReturned := lt.clk.Now()

		for range 2 {
			lt.clk.Advance(10 * time.Second)
			recvPing(t, c)
		}
		lt.clk.Advance(10 * time.Second)

		got := lt.wantSilentClose(t)
		if got.Reason != SilentCloseSilence || got.SilentFor != 30*time.Second {
			t.Errorf("silent close = %+v; want reason %q after 30s", got, SilentCloseSilence)
		}
		if d := lt.clk.Now().Sub(readerReturned); d != 30*time.Second {
			t.Errorf("closed %v after the reader returned; want 30s", d)
		}
	})
}

func TestLivenessSilenceDoesNotUseTimeOfDay(t *testing.T) {
	// A step of the system clock changes the time of day and nothing else.
	// A test cannot step the clock, so this checks what is stored: an
	// offset from the connect time, which a step cannot change.
	c := &sclient{connectedAt: time.Now()}
	if got := c.silentFor(c.connectedAt.Add(7 * time.Second)); got != 7*time.Second {
		t.Errorf("silence before any frame = %v; want 7s", got)
	}

	c.noteRecv(c.connectedAt.Add(20 * time.Second))
	if got := time.Duration(c.lastRecv.Load()); got != 20*time.Second {
		t.Errorf("stored time of the last frame = %v; want 20s after connect", got)
	}
	if got := c.silentFor(c.connectedAt.Add(30 * time.Second)); got != 10*time.Second {
		t.Errorf("silence = %v; want 10s", got)
	}
}

func TestSetClientLiveness(t *testing.T) {
	tests := []struct {
		name    string
		cfg     ClientLiveness
		wantErr string
	}{
		{"Off", ClientLiveness{}, ""},
		{"On", ClientLiveness{PingInterval: 10 * time.Second, ReadTimeout: 25 * time.Second}, ""},
		{"TimeoutIsTwoIntervals", ClientLiveness{PingInterval: 10 * time.Second, ReadTimeout: 20 * time.Second}, ""},
		{
			"TimeoutJustUnderTwoIntervals",
			ClientLiveness{PingInterval: 10 * time.Second, ReadTimeout: 20*time.Second - 1},
			"derp: read timeout 19.999999999s must be at least twice the ping interval 10s",
		},
		{
			"TimeoutBetweenOneAndTwoIntervals",
			ClientLiveness{PingInterval: 10 * time.Second, ReadTimeout: 15 * time.Second},
			"derp: read timeout 15s must be at least twice the ping interval 10s",
		},
		{
			"TimeoutEqualsInterval",
			ClientLiveness{PingInterval: 10 * time.Second, ReadTimeout: 10 * time.Second},
			"derp: read timeout 10s must be at least twice the ping interval 10s",
		},
		{
			"NegativeProbeTimeout",
			ClientLiveness{ProbeTimeout: -time.Second},
			"derp: liveness durations must not be negative",
		},
		{"ProbeOnly", ClientLiveness{ProbeTimeout: 3 * time.Second}, ""},
		{
			"NegativeInterval",
			ClientLiveness{PingInterval: -time.Second},
			"derp: liveness durations must not be negative",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := NewServer(key.NewNode(), t.Logf)
			defer s.Close()
			err := s.SetClientLiveness(tt.cfg)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || err.Error() != tt.wantErr {
				t.Fatalf("error = %v; want %q", err, tt.wantErr)
			}
		})
	}
}
