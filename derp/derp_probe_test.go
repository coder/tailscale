// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package derp

import (
	"testing"
	"time"

	"tailscale.com/types/key"
)

var probeOn = ClientLiveness{
	PingInterval: 10 * time.Second,
	ReadTimeout:  25 * time.Second,
	ProbeTimeout: 3 * time.Second,
}

// routeFwd stands in for the link to another server in the mesh.
type routeFwd struct {
	name string
	got  chan []byte
}

func newRouteFwd(name string) *routeFwd {
	return &routeFwd{name: name, got: make(chan []byte, 8)}
}

func (f *routeFwd) ForwardPacket(src, dst key.NodePublic, payload []byte) error {
	f.got <- append([]byte(nil), payload...)
	return nil
}

func (f *routeFwd) String() string { return f.name }

// waitSendLoopIdle returns once the server has handled every event that was
// ready for c. The server flushes only when no event is waiting, so the
// packet reaches c after all of them.
func waitSendLoopIdle(t *testing.T, from, c *testClient) {
	t.Helper()
	if err := from.c.Send(c.pub, []byte("sync")); err != nil {
		t.Fatal(err)
	}
	for {
		m, err := c.c.recvTimeout(recvWait)
		if err != nil {
			t.Fatalf("%s: waiting for a packet: %v", c.name, err)
		}
		switch m := m.(type) {
		case ReceivedPacket:
			return
		case KeepAliveMessage:
		default:
			t.Fatalf("%s: waiting for a packet: got %T", c.name, m)
		}
	}
}

func (lt *livenessTest) wantPingsSent(t *testing.T, want int64) {
	t.Helper()
	if got := lt.ts.s.sentPing.Value(); got != want {
		t.Fatalf("sent_ping = %d; want %d", got, want)
	}
}

func TestProbeClosesDeadConnection(t *testing.T) {
	lt := newLivenessTest(t, probeOn)
	w := newTestWatcher(t, lt.ts, "watcher")
	w.wantPresent(t, w.pub)
	peer := newRegularClient(t, lt.ts, "peer")
	w.wantPresent(t, peer.pub)
	c := newAckingClient(t, lt.ts, "agent")
	w.wantPresent(t, c.pub)
	lt.answerPings(t, c, 10*time.Second, 2)

	// The connection dies without a close, and 4 seconds later another
	// server reports the client.
	lt.clk.Advance(4 * time.Second)
	other := newRouteFwd("other")
	lt.ts.s.AddPacketForwarder(c.pub, other)
	recvPing(t, c)
	lt.waitReadersIdle(t)
	lt.clk.Advance(3 * time.Second)

	got := lt.wantSilentClose(t)
	if got.Key != c.pub || got.Reason != SilentCloseProbe || got.SilentFor != 7*time.Second {
		t.Errorf("silent close = %+v; want reason %q after 7s", got, SilentCloseProbe)
	}
	wantConnClosed(t, c)
	w.wantGone(t, c.pub)
	if n := lt.silentCloses(SilentCloseProbe); n != 1 {
		t.Errorf("silent closes for probe = %d; want 1", n)
	}
	if n := lt.silentCloses(SilentCloseSilence); n != 0 {
		t.Errorf("silent closes for silence = %d; want 0", n)
	}

	if err := peer.c.Send(c.pub, []byte("hello")); err != nil {
		t.Fatal(err)
	}
	select {
	case payload := <-other.got:
		if string(payload) != "hello" {
			t.Errorf("forwarded %q; want %q", payload, "hello")
		}
	case <-time.After(recvWait):
		t.Fatal("packet for the client was not forwarded to the other server")
	}
}

func TestProbeKeepsHealthyConnection(t *testing.T) {
	lt := newLivenessTest(t, probeOn)
	peer := newRegularClient(t, lt.ts, "peer")
	c := newAckingClient(t, lt.ts, "agent")
	lt.answerPings(t, c, 10*time.Second, 2)

	lt.clk.Advance(4 * time.Second)
	lt.ts.s.AddPacketForwarder(c.pub, newRouteFwd("other"))
	ping, _ := recvPing(t, c)
	if err := c.c.SendPong(ping); err != nil {
		t.Fatal(err)
	}
	waitExpvar(t, "got_pong", &lt.ts.s.gotPong, 3)
	lt.clk.Advance(3 * time.Second)
	waitSendLoopIdle(t, peer, c)
	lt.wantNoSilentClose(t)

	lt.answerPings(t, c, 3*time.Second, 1)
	lt.answerPings(t, c, 10*time.Second, 2)
	lt.wantNoSilentClose(t)
}

func TestProbeNeedsMatchingPong(t *testing.T) {
	lt := newLivenessTest(t, probeOn)
	peer := newRegularClient(t, lt.ts, "peer")
	c := newAckingClient(t, lt.ts, "agent")
	lt.answerPings(t, c, 10*time.Second, 2)

	lt.clk.Advance(4 * time.Second)
	lt.ts.s.AddPacketForwarder(c.pub, newRouteFwd("other"))
	ping, _ := recvPing(t, c)

	// Frames the client sent before its connection died arrive late.
	if err := c.c.Send(peer.pub, []byte("old")); err != nil {
		t.Fatal(err)
	}
	if _, err := peer.c.recvTimeout(recvWait); err != nil {
		t.Fatal(err)
	}
	stale := ping
	stale[0]++
	if err := c.c.SendPong(stale); err != nil {
		t.Fatal(err)
	}
	waitExpvar(t, "got_pong", &lt.ts.s.gotPong, 3)
	lt.waitReadersIdle(t)
	lt.clk.Advance(3 * time.Second)

	got := lt.wantSilentClose(t)
	if got.Reason != SilentCloseProbe || got.SilentFor != 3*time.Second {
		t.Errorf("silent close = %+v; want reason %q after 3s", got, SilentCloseProbe)
	}
	wantConnClosed(t, c)
}

func TestProbeOffLeavesSilenceCheck(t *testing.T) {
	lt := newLivenessTest(t, ClientLiveness{PingInterval: 10 * time.Second, ReadTimeout: 25 * time.Second})
	peer := newRegularClient(t, lt.ts, "peer")
	c := newAckingClient(t, lt.ts, "agent")
	lt.answerPings(t, c, 10*time.Second, 2)

	lt.clk.Advance(4 * time.Second)
	lt.ts.s.AddPacketForwarder(c.pub, newRouteFwd("other"))
	waitSendLoopIdle(t, peer, c)
	lt.wantPingsSent(t, 2)

	lt.clk.Advance(6 * time.Second)
	recvPing(t, c)
	lt.clk.Advance(10 * time.Second)
	recvPing(t, c)
	lt.clk.Advance(10 * time.Second)

	got := lt.wantSilentClose(t)
	if got.Reason != SilentCloseSilence || got.SilentFor != 30*time.Second {
		t.Errorf("silent close = %+v; want reason %q after 30s", got, SilentCloseSilence)
	}
}

func TestProbeWithoutSilenceCheck(t *testing.T) {
	lt := newLivenessTest(t, ClientLiveness{ProbeTimeout: 3 * time.Second})
	c := newAckingClient(t, lt.ts, "agent")

	lt.ts.s.AddPacketForwarder(c.pub, newRouteFwd("other"))
	recvPing(t, c)
	lt.clk.Advance(3 * time.Second)

	got := lt.wantSilentClose(t)
	if got.Reason != SilentCloseProbe || got.SilentFor != 3*time.Second {
		t.Errorf("silent close = %+v; want reason %q after 3s", got, SilentCloseProbe)
	}
}

func TestProbeSkipsClientsThatAreNotChecked(t *testing.T) {
	tests := []struct {
		name    string
		connect func(t *testing.T, ts *testServer) *testClient
	}{
		{"ClientDoesNotAnswerPings", func(t *testing.T, ts *testServer) *testClient {
			return newRegularClient(t, ts, "plain")
		}},
		{"MeshPeer", func(t *testing.T, ts *testServer) *testClient {
			return newPingClient(t, ts, "mesh", key.NewNode(), MeshKey("mesh-key"), CanAckPings(true))
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lt := newLivenessTest(t, probeOn)
			peer := newRegularClient(t, lt.ts, "peer")
			c := tt.connect(t, lt.ts)

			lt.ts.s.AddPacketForwarder(c.pub, newRouteFwd("other"))
			waitSendLoopIdle(t, peer, c)
			lt.clk.Advance(3 * time.Second)
			waitSendLoopIdle(t, peer, c)

			lt.wantPingsSent(t, 0)
			lt.wantNoSilentClose(t)
		})
	}
}

func TestProbeOnlyForClientsConnectedHere(t *testing.T) {
	lt := newLivenessTest(t, probeOn)
	peer := newRegularClient(t, lt.ts, "peer")
	c1 := newAckingClient(t, lt.ts, "agent1")
	c2 := newAckingClient(t, lt.ts, "agent2")

	// Another server reports three clients. Only agent2 is also connected
	// here.
	other := newRouteFwd("other")
	lt.ts.s.AddPacketForwarder(c2.pub, other)
	lt.ts.s.AddPacketForwarder(key.NewNode().Public(), other)
	lt.ts.s.AddPacketForwarder(key.NewNode().Public(), other)

	ping, _ := recvPing(t, c2)
	if err := c2.c.SendPong(ping); err != nil {
		t.Fatal(err)
	}
	waitExpvar(t, "got_pong", &lt.ts.s.gotPong, 1)
	waitSendLoopIdle(t, peer, c1)
	lt.wantPingsSent(t, 1)

	lt.clk.Advance(3 * time.Second)
	waitSendLoopIdle(t, peer, c1)
	waitSendLoopIdle(t, peer, c2)
	lt.wantNoSilentClose(t)
}

func TestProbeOneAtATime(t *testing.T) {
	lt := newLivenessTest(t, probeOn)
	peer := newRegularClient(t, lt.ts, "peer")
	c := newAckingClient(t, lt.ts, "agent")
	first, second := newRouteFwd("first"), newRouteFwd("second")

	lt.ts.s.AddPacketForwarder(c.pub, first)
	ping1, _ := recvPing(t, c)

	// A second report while the first probe is unanswered sends no ping.
	lt.ts.s.AddPacketForwarder(c.pub, second)
	waitSendLoopIdle(t, peer, c)
	lt.wantPingsSent(t, 1)

	if err := c.c.SendPong(ping1); err != nil {
		t.Fatal(err)
	}
	waitExpvar(t, "got_pong", &lt.ts.s.gotPong, 1)

	// A repeated report after the answer probes again, with new bytes.
	lt.ts.s.AddPacketForwarder(c.pub, first)
	ping2, _ := recvPing(t, c)
	if ping2 == ping1 {
		t.Error("second probe reused the bytes of the first")
	}
	if err := c.c.SendPong(ping2); err != nil {
		t.Fatal(err)
	}
	waitExpvar(t, "got_pong", &lt.ts.s.gotPong, 2)

	lt.clk.Advance(3 * time.Second)
	waitSendLoopIdle(t, peer, c)
	lt.wantPingsSent(t, 2)
	lt.wantNoSilentClose(t)
}

func TestProbeTimeoutCountsFromItsOwnPing(t *testing.T) {
	lt := newLivenessTest(t, probeOn)
	peer := newRegularClient(t, lt.ts, "peer")
	c := newAckingClient(t, lt.ts, "agent")
	other := newRouteFwd("other")

	lt.ts.s.AddPacketForwarder(c.pub, other)
	ping, _ := recvPing(t, c)
	if err := c.c.SendPong(ping); err != nil {
		t.Fatal(err)
	}
	waitExpvar(t, "got_pong", &lt.ts.s.gotPong, 1)

	// A second probe starts 2 seconds later and is not answered. The first
	// probe's 3 seconds end 1 second after that.
	lt.clk.Advance(2 * time.Second)
	lt.ts.s.AddPacketForwarder(c.pub, other)
	recvPing(t, c)
	lt.clk.Advance(1 * time.Second)
	waitSendLoopIdle(t, peer, c)
	lt.wantNoSilentClose(t)

	lt.clk.Advance(2 * time.Second)
	got := lt.wantSilentClose(t)
	if got.Reason != SilentCloseProbe || got.SilentFor != 5*time.Second {
		t.Errorf("silent close = %+v; want reason %q after 5s", got, SilentCloseProbe)
	}
}

func TestProbeBlockedReader(t *testing.T) {
	probeOnly := ClientLiveness{ProbeTimeout: 3 * time.Second}

	t.Run("HealthyClientIsKept", func(t *testing.T) {
		lt := newLivenessTest(t, probeOnly)
		peer := newRegularClient(t, lt.ts, "peer")
		c := newAckingClient(t, lt.ts, "agent")
		other := newRouteFwd("other")

		// The client answers the probe at once, but the server cannot
		// read the answer for 6 seconds.
		unblock := lt.blockReader(t, c)
		lt.ts.s.AddPacketForwarder(c.pub, other)
		ping, _ := recvPing(t, c)
		if err := c.c.SendPong(ping); err != nil {
			t.Fatal(err)
		}
		for range 2 {
			lt.clk.Advance(3 * time.Second)
			waitSendLoopIdle(t, peer, c)
			lt.wantNoSilentClose(t)
		}

		unblock()
		waitExpvar(t, "got_pong", &lt.ts.s.gotPong, 1)
		lt.clk.Advance(3 * time.Second)
		waitSendLoopIdle(t, peer, c)
		lt.wantNoSilentClose(t)

		lt.ts.s.AddPacketForwarder(c.pub, other)
		recvPing(t, c)
		lt.wantPingsSent(t, 2)
	})

	t.Run("DeadClientIsClosedAfterTheReaderReturns", func(t *testing.T) {
		lt := newLivenessTest(t, probeOnly)
		peer := newRegularClient(t, lt.ts, "peer")
		c := newAckingClient(t, lt.ts, "agent")

		unblock := lt.blockReader(t, c)
		lt.ts.s.AddPacketForwarder(c.pub, newRouteFwd("other"))
		recvPing(t, c)
		lt.clk.Advance(3 * time.Second)
		waitSendLoopIdle(t, peer, c)
		lt.wantNoSilentClose(t)

		unblock()
		lt.clk.Advance(3 * time.Second)
		got := lt.wantSilentClose(t)
		if got.Reason != SilentCloseProbe || got.SilentFor != 6*time.Second {
			t.Errorf("silent close = %+v; want reason %q after 6s", got, SilentCloseProbe)
		}
		wantConnClosed(t, c)
	})
}
