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
	resets        atomic.Int64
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

func (tc *countedTicker) Reset(d time.Duration) {
	tc.TickerController.Reset(d)
	tc.clock.resets.Add(1)
}

func (tc *countedTicker) Stop() {
	tc.once.Do(func() { tc.clock.tickers.Add(-1) })
	tc.TickerController.Stop()
}

func newLivenessTest(t *testing.T) *livenessTest {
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
	lt.ts = newTestServerWithSetup(t, context.Background(), func(s *Server) {
		s.clock = lt.clk
		s.SetOnSilentClose(func(e SilentClose) { lt.closes <- e })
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
				if c.checksLiveness() {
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

// firstTick advances the clock to the first liveness tick and waits until
// the send loop of every checked client has handled it. A send loop resets
// its ticker on the first tick, and the fake clock must not move while it
// does.
func (lt *livenessTest) firstTick(t *testing.T) {
	t.Helper()
	lt.clk.Advance(livenessTick)
	var want int64
	s := lt.ts.s
	s.mu.Lock()
	for _, set := range s.clients {
		set.ForeachClient(func(c *sclient) {
			if c.checksLiveness() {
				want++
			}
		})
	}
	s.mu.Unlock()
	deadline := time.Now().Add(recvWait)
	for lt.clk.resets.Load() != want {
		if time.Now().After(deadline) {
			t.Fatalf("first ticks handled = %d; want %d", lt.clk.resets.Load(), want)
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
			t.Fatalf("silent closes for %s = %d; want 0", reason, n)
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

// sendPacketTo sends a packet from one client to another and waits until it
// arrives. By then the server has written a packet to the receiver.
func sendPacketTo(t *testing.T, from, to *testClient) {
	t.Helper()
	if err := from.c.Send(to.pub, []byte("hello")); err != nil {
		t.Fatal(err)
	}
	for {
		m, err := to.c.recvTimeout(recvWait)
		if err != nil {
			t.Fatalf("%s: waiting for a packet: %v", to.name, err)
		}
		switch m.(type) {
		case ReceivedPacket:
			return
		case KeepAliveMessage:
		default:
			t.Fatalf("%s: waiting for a packet: got %T", to.name, m)
		}
	}
}

func (lt *livenessTest) wantSentPings(t *testing.T, want int64) {
	t.Helper()
	if got := lt.ts.s.sentPing.Value(); got != want {
		t.Fatalf("sent_ping = %d; want %d", got, want)
	}
}

func TestLivenessClientsThatAreNotPinged(t *testing.T) {
	tests := []struct {
		name       string
		connect    func(t *testing.T, ts *testServer) *testClient
		sendPacket bool // a peer sends the client a packet first
	}{
		{
			name: "IdleClient",
			connect: func(t *testing.T, ts *testServer) *testClient {
				return newAckingClient(t, ts, "agent")
			},
		},
		{
			name: "ClientDoesNotAnswerPings",
			connect: func(t *testing.T, ts *testServer) *testClient {
				return newRegularClient(t, ts, "plain")
			},
			sendPacket: true,
		},
		{
			name: "MeshPeer",
			connect: func(t *testing.T, ts *testServer) *testClient {
				return newPingClient(t, ts, "mesh", key.NewNode(), MeshKey("mesh-key"), CanAckPings(true))
			},
			sendPacket: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lt := newLivenessTest(t)
			c := tt.connect(t, lt.ts)
			if tt.sendPacket {
				sendPacketTo(t, newRegularClient(t, lt.ts, "peer"), c)
			}

			// The client sends nothing for 140 seconds. Each advance crosses
			// one keep-alive, which shows the connection is still open.
			for range 2 {
				lt.clk.Advance(70 * time.Second)
				recvKeepAlive(t, c)
			}

			lt.wantNoSilentClose(t)
			lt.wantSentPings(t, 0)
		})
	}
}

func TestLivenessDeadClientWithTrafficIsClosed(t *testing.T) {
	lt := newLivenessTest(t)
	w := newTestWatcher(t, lt.ts, "watcher")
	w.wantPresent(t, w.pub)
	c := newAckingClient(t, lt.ts, "agent")
	w.wantPresent(t, c.pub)
	peer := newRegularClient(t, lt.ts, "peer")
	w.wantPresent(t, peer.pub)

	lt.clk.Advance(4 * time.Second)
	sendPacketTo(t, peer, c)

	// The tick at 10 seconds pings the client. The client never answers.
	lt.clk.Advance(6 * time.Second)
	recvPing(t, c)
	lt.clk.Advance(10 * time.Second)
	lt.clk.Advance(5 * time.Second)

	got := lt.wantSilentClose(t)
	if got.Key != c.pub {
		t.Errorf("Key = %v; want %v", got.Key, c.pub)
	}
	if got.Reason != SilentCloseSilence {
		t.Errorf("Reason = %q; want %q", got.Reason, SilentCloseSilence)
	}
	if got.SilentFor != 25*time.Second {
		t.Errorf("SilentFor = %v; want 25s", got.SilentFor)
	}
	if !strings.HasPrefix(got.RemoteAddr, "test-client-") {
		t.Errorf("RemoteAddr = %q; want the address the server was given", got.RemoteAddr)
	}
	wantConnClosed(t, c)
	w.wantGone(t, c.pub)
	if n := lt.silentCloses(SilentCloseSilence); n != 1 {
		t.Errorf("silent closes = %d; want 1", n)
	}
	lt.wantSentPings(t, 1)
}

func TestLivenessClientThatAnswersIsKept(t *testing.T) {
	tests := []struct {
		name   string
		answer func(t *testing.T, lt *livenessTest, c, peer *testClient, ping PingMessage)
	}{
		{
			name: "WithPong",
			answer: func(t *testing.T, lt *livenessTest, c, peer *testClient, ping PingMessage) {
				if err := c.c.SendPong(ping); err != nil {
					t.Fatal(err)
				}
				waitExpvar(t, "got_pong", &lt.ts.s.gotPong, 1)
			},
		},
		{
			name: "WithAnyFrame",
			answer: func(t *testing.T, lt *livenessTest, c, peer *testClient, ping PingMessage) {
				sendPacketTo(t, c, peer)
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lt := newLivenessTest(t)
			c := newAckingClient(t, lt.ts, "agent")
			peer := newRegularClient(t, lt.ts, "peer")
			sendPacketTo(t, peer, c)

			lt.clk.Advance(10 * time.Second)
			ping, _ := recvPing(t, c)
			tt.answer(t, lt, c, peer, ping)

			// The time to answer runs out at 25 seconds. The keep-alive
			// shows the server handled it and kept the connection.
			lt.clk.Advance(60 * time.Second)
			recvKeepAlive(t, c)

			lt.wantNoSilentClose(t)
			lt.wantSentPings(t, 1)
		})
	}
}

func TestLivenessOnlyFirstTickIsDelayed(t *testing.T) {
	lt := newLivenessTest(t)
	setLivenessJitter(t, 3*time.Second)
	c := newAckingClient(t, lt.ts, "agent")
	peer := newRegularClient(t, lt.ts, "peer")

	for i, d := range []time.Duration{13 * time.Second, 10 * time.Second, 10 * time.Second} {
		sendPacketTo(t, peer, c)
		lt.clk.Advance(d)
		ping, _ := recvPing(t, c)
		if err := c.c.SendPong(ping); err != nil {
			t.Fatal(err)
		}
		waitExpvar(t, "got_pong", &lt.ts.s.gotPong, int64(i)+1)
	}

	lt.wantNoSilentClose(t)
}

func TestLivenessPongIsReadAndDropped(t *testing.T) {
	lt := newLivenessTest(t)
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

	lt.clk.Advance(70 * time.Second)
	recvKeepAlive(t, c)
	lt.wantNoSilentClose(t)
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
			lt := newLivenessTest(t)
			lt.ts.s.dupPolicy = tt.policy
			peer := newRegularClient(t, lt.ts, "peer")
			priv := key.NewNode()

			// Each connection is sent a packet while it is the newest one,
			// so the next tick pings both.
			first := newPingClient(t, lt.ts, "first", priv, CanAckPings(true))
			sendPacketTo(t, peer, first)
			second := newPingClient(t, lt.ts, "second", priv, CanAckPings(true))
			waitExpvar(t, "dup_client_keys", &lt.ts.s.dupClientKeys, 1)
			sendPacketTo(t, peer, second)

			// The server probes the first connection when the second one
			// connects.
			probe, _ := recvPing(t, first)
			if err := first.c.SendPong(probe); err != nil {
				t.Fatal(err)
			}
			waitExpvar(t, "got_pong", &lt.ts.s.gotPong, 1)

			// Both connections are alive and answer. The first one answers
			// last.
			lt.clk.Advance(10 * time.Second)
			for _, c := range []*testClient{second, first} {
				want := lt.ts.s.gotPong.Value() + 1
				ping, _ := recvPing(t, c)
				if err := c.c.SendPong(ping); err != nil {
					t.Fatal(err)
				}
				waitExpvar(t, "got_pong", &lt.ts.s.gotPong, want)
			}
			lt.wantNoSilentClose(t)

			// A packet for the key still goes to the connection that
			// connected last.
			sendPacketTo(t, peer, second)
		})
	}
}

func TestLivenessCleanCloseIsNotReported(t *testing.T) {
	lt := newLivenessTest(t)
	w := newTestWatcher(t, lt.ts, "watcher")
	w.wantPresent(t, w.pub)
	c := newAckingClient(t, lt.ts, "agent")
	w.wantPresent(t, c.pub)
	peer := newRegularClient(t, lt.ts, "peer")
	w.wantPresent(t, peer.pub)
	sendPacketTo(t, peer, c)
	lt.clk.Advance(10 * time.Second)
	recvPing(t, c)

	c.close(t)
	w.wantGone(t, c.pub)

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
				if c.handling.Load() {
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
	t.Run("HealthyClientIsKept", func(t *testing.T) {
		lt := newLivenessTest(t)
		c := newAckingClient(t, lt.ts, "agent")
		peer := newRegularClient(t, lt.ts, "peer")
		unblock := lt.blockReader(t, c)
		sendPacketTo(t, peer, c)

		// The server cannot read an answer for 70 seconds, because its
		// reader is waiting on another server. It must not ping in that
		// time. The keep-alive shows the ticks were handled.
		lt.firstTick(t)
		lt.clk.Advance(60 * time.Second)
		recvKeepAlive(t, c)
		lt.wantSentPings(t, 0)
		unblock()

		lt.clk.Advance(10 * time.Second)
		ping, _ := recvPing(t, c)
		lt.wantSentPings(t, 1)
		if err := c.c.SendPong(ping); err != nil {
			t.Fatal(err)
		}
		waitExpvar(t, "got_pong", &lt.ts.s.gotPong, 1)
		lt.clk.Advance(15 * time.Second)
		lt.wantNoSilentClose(t)
	})

	t.Run("DeadClientIsClosedAfterTheReaderReturns", func(t *testing.T) {
		lt := newLivenessTest(t)
		c := newAckingClient(t, lt.ts, "agent")
		peer := newRegularClient(t, lt.ts, "peer")
		unblock := lt.blockReader(t, c)
		sendPacketTo(t, peer, c)

		lt.firstTick(t)
		lt.clk.Advance(60 * time.Second)
		recvKeepAlive(t, c)
		lt.wantNoSilentClose(t)
		unblock()

		lt.clk.Advance(10 * time.Second)
		recvPing(t, c)
		lt.clk.Advance(15 * time.Second)

		got := lt.wantSilentClose(t)
		if got.Reason != SilentCloseSilence || got.SilentFor != 25*time.Second {
			t.Errorf("silent close = %+v; want reason %q after 25s", got, SilentCloseSilence)
		}
		lt.wantSentPings(t, 1)
	})
}

func TestLivenessCheckTimeoutWaitsForTheReader(t *testing.T) {
	clk := tstest.NewClock(tstest.ClockOpts{Start: time.Unix(1_000_000, 0)})
	s := NewServer(key.NewNode(), t.Logf)
	defer s.Close()
	s.clock = clk
	c := &sclient{s: s, connectedAt: clk.Now()}
	c.check.Store(&livenessCheck{reason: SilentCloseSilence})

	wantTimerAfter := func(d time.Duration) {
		t.Helper()
		clk.Advance(d - 1)
		select {
		case <-c.checkTimeout:
			t.Fatalf("timer ran out before %v", d)
		default:
		}
		clk.Advance(1)
		select {
		case <-c.checkTimeout:
		default:
			t.Fatalf("timer did not run out after %v", d)
		}
	}

	// The reader is handling a frame, so an answer could be waiting unread.
	clk.Advance(answerTimeout)
	c.handling.Store(true)
	if err := c.onCheckTimeout(); err != nil {
		t.Fatalf("while the reader is busy: %v", err)
	}
	wantTimerAfter(answerTimeout)

	// The reader finished 5 seconds ago, so it gets the rest of the time.
	c.noteRecv(clk.Now().Add(-5 * time.Second))
	c.handling.Store(false)
	if err := c.onCheckTimeout(); err != nil {
		t.Fatalf("5s after the reader finished: %v", err)
	}
	wantTimerAfter(answerTimeout - 5*time.Second)

	if err := c.onCheckTimeout(); err != errSilentClient {
		t.Fatalf("after the reader waited the whole time: got %v; want %v", err, errSilentClient)
	}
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
