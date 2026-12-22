// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package derp

import (
	"testing"
	"time"

	"tailscale.com/types/key"
)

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
	sendPacketTo(t, from, c)
}

func answerPing(t *testing.T, lt *livenessTest, c *testClient) PingMessage {
	t.Helper()
	want := lt.ts.s.gotPong.Value() + 1
	ping, _ := recvPing(t, c)
	if err := c.c.SendPong(ping); err != nil {
		t.Fatal(err)
	}
	waitExpvar(t, "got_pong", &lt.ts.s.gotPong, want)
	return ping
}

func TestProbeClosesDeadConnection(t *testing.T) {
	lt := newLivenessTest(t)
	w := newTestWatcher(t, lt.ts, "watcher")
	w.wantPresent(t, w.pub)
	peer := newRegularClient(t, lt.ts, "peer")
	w.wantPresent(t, peer.pub)
	c := newAckingClient(t, lt.ts, "agent")
	w.wantPresent(t, c.pub)

	// The connection dies without a close, and 4 seconds after the client
	// connected another server reports the client.
	lt.clk.Advance(4 * time.Second)
	other := newRouteFwd("other")
	lt.ts.s.AddPacketForwarder(c.pub, other)
	recvPing(t, c)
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
	lt := newLivenessTest(t)
	peer := newRegularClient(t, lt.ts, "peer")
	c := newAckingClient(t, lt.ts, "agent")

	lt.clk.Advance(4 * time.Second)
	lt.ts.s.AddPacketForwarder(c.pub, newRouteFwd("other"))
	answerPing(t, lt, c)
	lt.clk.Advance(3 * time.Second)
	waitSendLoopIdle(t, peer, c)

	lt.wantNoSilentClose(t)
	lt.wantSentPings(t, 1)
}

func TestProbeNeedsMatchingPong(t *testing.T) {
	lt := newLivenessTest(t)
	peer := newRegularClient(t, lt.ts, "peer")
	c := newAckingClient(t, lt.ts, "agent")

	lt.clk.Advance(4 * time.Second)
	lt.ts.s.AddPacketForwarder(c.pub, newRouteFwd("other"))
	ping, _ := recvPing(t, c)

	// Frames the client sent before its connection died arrive 1 second
	// into the probe.
	lt.clk.Advance(1 * time.Second)
	sendPacketTo(t, c, peer)
	stale := ping
	stale[0]++
	if err := c.c.SendPong(stale); err != nil {
		t.Fatal(err)
	}
	waitExpvar(t, "got_pong", &lt.ts.s.gotPong, 1)
	lt.waitReadersIdle(t)

	// When the probe's 3 seconds end, the server has read nothing for only
	// 2 seconds. It waits 1 second more.
	lt.clk.Advance(2 * time.Second)
	waitSendLoopIdle(t, peer, c)
	lt.wantNoSilentClose(t)
	lt.clk.Advance(1 * time.Second)

	got := lt.wantSilentClose(t)
	if got.Reason != SilentCloseProbe || got.SilentFor != 3*time.Second {
		t.Errorf("silent close = %+v; want reason %q after 3s", got, SilentCloseProbe)
	}
	wantConnClosed(t, c)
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
			lt := newLivenessTest(t)
			peer := newRegularClient(t, lt.ts, "peer")
			c := tt.connect(t, lt.ts)

			lt.ts.s.AddPacketForwarder(c.pub, newRouteFwd("other"))
			waitSendLoopIdle(t, peer, c)
			lt.clk.Advance(3 * time.Second)
			waitSendLoopIdle(t, peer, c)

			lt.wantSentPings(t, 0)
			lt.wantNoSilentClose(t)
		})
	}
}

func TestProbeOnlyForClientsConnectedHere(t *testing.T) {
	lt := newLivenessTest(t)
	peer := newRegularClient(t, lt.ts, "peer")
	c1 := newAckingClient(t, lt.ts, "agent1")
	c2 := newAckingClient(t, lt.ts, "agent2")

	// Another server reports three clients. Only agent2 is also connected
	// here.
	other := newRouteFwd("other")
	lt.ts.s.AddPacketForwarder(c2.pub, other)
	lt.ts.s.AddPacketForwarder(key.NewNode().Public(), other)
	lt.ts.s.AddPacketForwarder(key.NewNode().Public(), other)

	answerPing(t, lt, c2)
	waitSendLoopIdle(t, peer, c1)
	lt.wantSentPings(t, 1)

	lt.clk.Advance(3 * time.Second)
	waitSendLoopIdle(t, peer, c1)
	waitSendLoopIdle(t, peer, c2)
	lt.wantNoSilentClose(t)
}

func TestProbeOneAtATime(t *testing.T) {
	lt := newLivenessTest(t)
	peer := newRegularClient(t, lt.ts, "peer")
	c := newAckingClient(t, lt.ts, "agent")
	first, second := newRouteFwd("first"), newRouteFwd("second")

	lt.ts.s.AddPacketForwarder(c.pub, first)
	ping1, _ := recvPing(t, c)

	// A second report while the first probe is unanswered sends no ping.
	lt.ts.s.AddPacketForwarder(c.pub, second)
	waitSendLoopIdle(t, peer, c)
	lt.wantSentPings(t, 1)

	if err := c.c.SendPong(ping1); err != nil {
		t.Fatal(err)
	}
	waitExpvar(t, "got_pong", &lt.ts.s.gotPong, 1)

	// A repeated report after the answer probes again, with new bytes.
	lt.ts.s.AddPacketForwarder(c.pub, first)
	if ping2 := answerPing(t, lt, c); ping2 == ping1 {
		t.Error("second probe reused the bytes of the first")
	}

	lt.clk.Advance(3 * time.Second)
	waitSendLoopIdle(t, peer, c)
	lt.wantSentPings(t, 2)
	lt.wantNoSilentClose(t)
}

func TestProbeTimeoutCountsFromItsOwnPing(t *testing.T) {
	lt := newLivenessTest(t)
	peer := newRegularClient(t, lt.ts, "peer")
	c := newAckingClient(t, lt.ts, "agent")
	other := newRouteFwd("other")

	lt.ts.s.AddPacketForwarder(c.pub, other)
	answerPing(t, lt, c)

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

func TestProbeTakesOverCheckOfClientWithTraffic(t *testing.T) {
	lt := newLivenessTest(t)
	peer := newRegularClient(t, lt.ts, "peer")
	c := newAckingClient(t, lt.ts, "agent")

	// The tick at 10 seconds pings the client and gives it 15 seconds.
	sendPacketTo(t, peer, c)
	lt.firstTick(t)
	recvPing(t, c)

	// Another server reports the client 2 seconds later. The client now
	// has 3 seconds, and has to send the probe's bytes back.
	lt.clk.Advance(2 * time.Second)
	lt.ts.s.AddPacketForwarder(c.pub, newRouteFwd("other"))
	recvPing(t, c)
	lt.clk.Advance(3 * time.Second)

	got := lt.wantSilentClose(t)
	if got.Reason != SilentCloseProbe || got.SilentFor != 15*time.Second {
		t.Errorf("silent close = %+v; want reason %q after 15s", got, SilentCloseProbe)
	}
	lt.wantSentPings(t, 2)
}

func TestProbeOnSecondConnectionWithSameKey(t *testing.T) {
	t.Run("DeadOldConnectionIsClosed", func(t *testing.T) {
		lt := newLivenessTest(t)
		peer := newRegularClient(t, lt.ts, "peer")
		priv := key.NewNode()
		old := newPingClient(t, lt.ts, "old", priv, CanAckPings(true))

		// The old connection dies without a close and the client connects
		// again to the same server.
		lt.clk.Advance(4 * time.Second)
		fresh := newPingClient(t, lt.ts, "fresh", priv, CanAckPings(true))
		recvPing(t, old)
		lt.clk.Advance(3 * time.Second)

		got := lt.wantSilentClose(t)
		if got.Key != priv.Public() || got.Reason != SilentCloseProbe || got.SilentFor != 7*time.Second {
			t.Errorf("silent close = %+v; want the old connection, reason %q after 7s", got, SilentCloseProbe)
		}
		wantConnClosed(t, old)
		waitExpvar(t, "dup_client_keys", &lt.ts.s.dupClientKeys, 0)
		sendPacketTo(t, peer, fresh)
		lt.wantSentPings(t, 1)
	})

	t.Run("HealthyOldConnectionsAreKept", func(t *testing.T) {
		lt := newLivenessTest(t)
		peer := newRegularClient(t, lt.ts, "peer")
		priv := key.NewNode()
		first := newPingClient(t, lt.ts, "first", priv, CanAckPings(true))
		second := newPingClient(t, lt.ts, "second", priv, CanAckPings(true))
		answerPing(t, lt, first)

		// A third connection probes both older ones.
		third := newPingClient(t, lt.ts, "third", priv, CanAckPings(true))
		answerPing(t, lt, first)
		answerPing(t, lt, second)

		lt.clk.Advance(3 * time.Second)
		sendPacketTo(t, peer, third)
		lt.wantNoSilentClose(t)
		lt.wantSentPings(t, 3)
	})
}

func TestProbeBlockedReader(t *testing.T) {
	t.Run("HealthyClientIsKept", func(t *testing.T) {
		lt := newLivenessTest(t)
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
		lt.wantSentPings(t, 1)
	})

	t.Run("DeadClientIsClosedAfterTheReaderReturns", func(t *testing.T) {
		lt := newLivenessTest(t)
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
		if got.Reason != SilentCloseProbe || got.SilentFor != 3*time.Second {
			t.Errorf("silent close = %+v; want reason %q after 3s", got, SilentCloseProbe)
		}
		wantConnClosed(t, c)
	})
}
