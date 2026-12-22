// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package derphttp

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"tailscale.com/derp"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
)

// These tests use real sockets, the real clock and the server's own
// timeouts, so they only assert that something happens before
// eventuallyWait. The exact times are tested in package derp on a fake
// clock.
const (
	// A dead connection with traffic is closed up to 35 seconds after the
	// first packet: 20 seconds to the first tick and 15 to answer.
	eventuallyWait = 60 * time.Second
	eventuallyStep = 25 * time.Millisecond

	// probeWait is longer than the 3 seconds a client has to answer a probe.
	probeWait = 4 * time.Second
)

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(eventuallyWait)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting until %s", what)
		}
		time.Sleep(eventuallyStep)
	}
}

// meshServer is one relay server of a mesh.
type meshServer struct {
	name string
	srv  *derp.Server
	url  string
	addr string

	sender *Client // a client connected straight to this server

	websockets atomic.Int64

	mu     sync.Mutex
	closes []derp.SilentClose
	routes map[key.NodePublic]int // routes to other servers, by client
}

func (m *meshServer) silentCloses() []derp.SilentClose {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]derp.SilentClose(nil), m.closes...)
}

func (m *meshServer) hasRoute(k key.NodePublic) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.routes[k] > 0
}

func (m *meshServer) noteRoute(k key.NodePublic, delta int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.routes[k] += delta
}

// serveWebsocket accepts the WebSocket form of a relay connection, as
// cmd/derper does.
func (m *meshServer) serveWebsocket(w http.ResponseWriter, r *http.Request) {
	c, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		Subprotocols:    []string{"derp"},
		CompressionMode: websocket.CompressionDisabled,
	})
	if err != nil {
		return
	}
	defer c.Close(websocket.StatusInternalError, "closing")
	m.websockets.Add(1)
	wc := websocket.NetConn(r.Context(), c, websocket.MessageBinary)
	brw := bufio.NewReadWriter(bufio.NewReader(wc), bufio.NewWriter(wc))
	m.srv.Accept(r.Context(), wc, brw, r.RemoteAddr)
}

// newMesh starts one server per name and connects each of them to all the
// others.
func newMesh(t *testing.T, names ...string) []*meshServer {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	var servers []*meshServer
	for _, name := range names {
		m := &meshServer{name: name, routes: map[key.NodePublic]int{}}
		m.srv = derp.NewServer(key.NewNode(), logger.Discard)
		m.srv.SetMeshKey("mesh-key")
		m.srv.SetOnSilentClose(func(e derp.SilentClose) {
			m.mu.Lock()
			defer m.mu.Unlock()
			m.closes = append(m.closes, e)
		})
		t.Cleanup(func() { m.srv.Close() })

		relay := Handler(m.srv)
		httpsrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
				m.serveWebsocket(w, r)
				return
			}
			relay.ServeHTTP(w, r)
		}))
		t.Cleanup(httpsrv.Close)
		m.url = httpsrv.URL
		m.addr = strings.TrimPrefix(httpsrv.URL, "http://")
		servers = append(servers, m)
	}

	for _, self := range servers {
		for _, other := range servers {
			if self == other {
				continue
			}
			link, err := NewClient(self.srv.PrivateKey(), other.url, logger.Discard)
			if err != nil {
				t.Fatal(err)
			}
			link.MeshKey = "mesh-key"
			t.Cleanup(func() { link.Close() })
			go link.RunWatchConnectionLoop(ctx, self.srv.PublicKey(), logger.Discard,
				func(k key.NodePublic) {
					self.noteRoute(k, 1)
					self.srv.AddPacketForwarder(k, link)
				},
				func(k key.NodePublic) {
					self.noteRoute(k, -1)
					self.srv.RemovePacketForwarder(k, link)
				})
		}
	}

	for _, m := range servers {
		sender, err := NewClient(key.NewNode(), m.url, logger.Discard)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { sender.Close() })
		if err := sender.Connect(ctx); err != nil {
			t.Fatal(err)
		}
		go func() {
			for {
				if _, err := sender.Recv(); errors.Is(err, ErrClientClosed) {
					return
				}
			}
		}()
		m.sender = sender
	}
	return servers
}

// meshAgent is a client that reconnects by itself, as a workspace agent
// does.
type meshAgent struct {
	pub key.NodePublic
	c   *Client

	mu  sync.Mutex
	got map[string]bool
}

type agentOpts struct {
	priv       key.NodePrivate // a new key if zero
	websockets bool
	noPongs    bool // the client does not say it answers pings, as an old client
}

func newMeshAgent(t *testing.T, url string, opts agentOpts) *meshAgent {
	t.Helper()
	priv := opts.priv
	if priv.IsZero() {
		priv = key.NewNode()
	}
	c, err := NewClient(priv, url, logger.Discard)
	if err != nil {
		t.Fatal(err)
	}
	c.SetCanAckPings(!opts.noPongs)
	c.ForceWebsockets = opts.websockets
	t.Cleanup(func() { c.Close() })
	if err := c.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	a := &meshAgent{pub: priv.Public(), c: c, got: map[string]bool{}}
	go a.run()
	return a
}

func (a *meshAgent) run() {
	for {
		m, err := a.c.Recv()
		if errors.Is(err, ErrClientClosed) {
			return
		}
		if err != nil {
			time.Sleep(eventuallyStep)
			continue
		}
		switch m := m.(type) {
		case derp.PingMessage:
			a.c.SendPong(m)
		case derp.ReceivedPacket:
			a.mu.Lock()
			a.got[string(m.Data)] = true
			a.mu.Unlock()
		}
	}
}

func (a *meshAgent) received(payload string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.got[payload]
}

var reachRound atomic.Int64

// wantAllReach waits until a packet sent through each server, after this
// call began, has arrived at each agent.
func wantAllReach(t *testing.T, servers []*meshServer, agents ...*meshAgent) {
	t.Helper()
	round := reachRound.Add(1)
	payload := func(m *meshServer) string { return fmt.Sprintf("round %d via %s", round, m.name) }

	deadline := time.Now().Add(eventuallyWait)
	for {
		var missing []string
		for i, a := range agents {
			for _, m := range servers {
				if a.received(payload(m)) {
					continue
				}
				missing = append(missing, fmt.Sprintf("agent %d via %s", i, m.name))
				m.sender.Send(a.pub, []byte(payload(m)))
			}
		}
		if len(missing) == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("packets did not arrive: %s", strings.Join(missing, ", "))
		}
		time.Sleep(eventuallyStep)
	}
}

func wantBackend(t *testing.T, c *proxiedConn, m *meshServer) {
	t.Helper()
	if c.backend != m.addr {
		t.Fatalf("connection went to %s; want server %s at %s", c.backend, m.name, m.addr)
	}
}

func wantSilentCloses(t *testing.T, m *meshServer, want int) {
	t.Helper()
	if got := m.silentCloses(); len(got) != want {
		t.Fatalf("server %s closed %d silent connections; want %d: %+v", m.name, len(got), want, got)
	}
}

func TestMeshCleanCloseThenReconnectToAnotherServer(t *testing.T) {
	t.Parallel()
	servers := newMesh(t, "A", "B", "C")
	a, b := servers[0], servers[1]
	proxy := newFreezeProxy(t)

	proxy.route(a.addr)
	agent := newMeshAgent(t, proxy.url(), agentOpts{})
	first := proxy.nextConn(t)
	wantBackend(t, first, a)
	wantAllReach(t, servers, agent)

	proxy.route(b.addr)
	first.close()
	wantBackend(t, proxy.nextConn(t), b)

	wantAllReach(t, servers, agent)
	for _, m := range servers {
		wantSilentCloses(t, m, 0)
	}
}

func TestMeshFrozenConnectionThenReconnectToAnotherServer(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		servers    []string
		websockets bool
	}{
		{"ThreeServers", []string{"A", "B", "C"}, false},
		{"TwoServers", []string{"A", "B"}, false},
		{"WebSocket", []string{"A", "B", "C"}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			servers := newMesh(t, tt.servers...)
			a, b := servers[0], servers[1]
			proxy := newFreezeProxy(t)

			proxy.route(a.addr)
			agent := newMeshAgent(t, proxy.url(), agentOpts{websockets: tt.websockets})
			first := proxy.nextConn(t)
			wantBackend(t, first, a)
			wantAllReach(t, servers, agent)
			if tt.websockets && a.websockets.Load() != 1 {
				t.Fatalf("server A accepted %d WebSocket connections; want 1", a.websockets.Load())
			}

			proxy.route(b.addr)
			first.freeze()
			first.dropClient()
			wantBackend(t, proxy.nextConn(t), b)

			wantAllReach(t, servers, agent)
			wantSilentCloses(t, a, 1)
			if got := a.silentCloses()[0]; got.Key != agent.pub || got.Reason != derp.SilentCloseProbe {
				t.Errorf("server A reported %+v; want the agent with reason %q", got, derp.SilentCloseProbe)
			}
			for _, m := range servers[1:] {
				wantSilentCloses(t, m, 0)
			}
		})
	}
}

func TestMeshFrozenConnectionThenReconnectToTheSameServer(t *testing.T) {
	t.Parallel()
	servers := newMesh(t, "A", "B", "C")
	a := servers[0]
	proxy := newFreezeProxy(t)

	proxy.route(a.addr)
	agent := newMeshAgent(t, proxy.url(), agentOpts{})
	first := proxy.nextConn(t)
	wantBackend(t, first, a)
	wantAllReach(t, servers, agent)

	first.freeze()
	first.dropClient()
	wantBackend(t, proxy.nextConn(t), a)

	wantAllReach(t, servers, agent)
	eventually(t, "server A closes the first connection", func() bool {
		return len(a.silentCloses()) == 1
	})
	if got := a.silentCloses()[0]; got.Key != agent.pub || got.Reason != derp.SilentCloseProbe {
		t.Errorf("server A reported %+v; want the agent with reason %q", got, derp.SilentCloseProbe)
	}
	if !a.srv.IsClientConnectedForTest(agent.pub) {
		t.Error("server A has no connection for the agent")
	}
	for _, m := range servers[1:] {
		wantSilentCloses(t, m, 0)
	}
}

func TestMeshServerWithoutTheClientUsesTheNewestRoute(t *testing.T) {
	t.Parallel()
	servers := newMesh(t, "A", "B", "C")
	a, b, c := servers[0], servers[1], servers[2]
	proxy := newFreezeProxy(t)

	// This client does not answer pings, so server A never checks its
	// connection and keeps the frozen one.
	proxy.route(a.addr)
	agent := newMeshAgent(t, proxy.url(), agentOpts{noPongs: true})
	first := proxy.nextConn(t)
	wantBackend(t, first, a)
	wantAllReach(t, servers, agent)

	proxy.route(b.addr)
	first.freeze()
	first.dropClient()
	wantBackend(t, proxy.nextConn(t), b)

	// Server C has two routes for the client, through A and through B.
	// The packet arrives only if C uses the one through B.
	wantAllReach(t, []*meshServer{b, c}, agent)
	time.Sleep(probeWait)
	wantAllReach(t, []*meshServer{b, c}, agent)

	if !a.srv.IsClientConnectedForTest(agent.pub) {
		t.Error("server A closed the connection of a client that does not answer pings")
	}
	for _, m := range servers {
		wantSilentCloses(t, m, 0)
	}
}

func TestMeshFrozenConnectionThatIsNeverReplaced(t *testing.T) {
	t.Parallel()
	servers := newMesh(t, "A", "B", "C")
	a := servers[0]
	proxy := newFreezeProxy(t)

	proxy.route(a.addr)
	agent := newMeshAgent(t, proxy.url(), agentOpts{})
	first := proxy.nextConn(t)
	wantBackend(t, first, a)
	wantAllReach(t, servers, agent)

	// The agent is gone for good: its connection freezes and it never
	// connects again. Server A only checks a connection it sends packets
	// to, so a sender keeps trying to reach the agent.
	first.freeze()
	agent.c.Close()

	eventually(t, "server A has no connection for the agent", func() bool {
		a.sender.Send(agent.pub, []byte("anyone there"))
		return !a.srv.IsClientConnectedForTest(agent.pub)
	})
	for _, m := range servers[1:] {
		eventually(t, "server "+m.name+" has no route for the agent", func() bool {
			return !m.hasRoute(agent.pub)
		})
	}
	wantSilentCloses(t, a, 1)
	if got := a.silentCloses()[0]; got.Key != agent.pub || got.Reason != derp.SilentCloseSilence {
		t.Errorf("server A reported %+v; want the agent with reason %q", got, derp.SilentCloseSilence)
	}
}

func TestMeshHealthyConnectionSurvivesProbe(t *testing.T) {
	t.Parallel()
	servers := newMesh(t, "A", "B", "C")
	a, b := servers[0], servers[1]

	// Two live clients use one key, one on A and one on B. A probes its
	// own connection when B reports the key, and the client answers.
	priv := key.NewNode()
	onA := newMeshAgent(t, a.url, agentOpts{priv: priv})
	eventually(t, "server B has a route for the client", func() bool { return b.hasRoute(onA.pub) })
	newMeshAgent(t, b.url, agentOpts{priv: priv})
	eventually(t, "server A has a route for the client", func() bool { return a.hasRoute(onA.pub) })

	time.Sleep(probeWait)
	for _, m := range []*meshServer{a, b} {
		wantSilentCloses(t, m, 0)
		if !m.srv.IsClientConnectedForTest(onA.pub) {
			t.Errorf("server %s has no connection for the client", m.name)
		}
	}
}

func TestMeshAgentMovesAwayAndComesBack(t *testing.T) {
	t.Parallel()
	servers := newMesh(t, "A", "B", "C")
	a, b, c := servers[0], servers[1], servers[2]
	proxy := newFreezeProxy(t)

	proxy.route(a.addr)
	agent := newMeshAgent(t, proxy.url(), agentOpts{})
	first := proxy.nextConn(t)
	wantBackend(t, first, a)
	wantAllReach(t, servers, agent)

	proxy.route(b.addr)
	first.freeze()
	first.dropClient()
	second := proxy.nextConn(t)
	wantBackend(t, second, b)
	eventually(t, "server A closes the first connection", func() bool {
		return len(a.silentCloses()) == 1
	})

	proxy.route(a.addr)
	second.freeze()
	second.dropClient()
	wantBackend(t, proxy.nextConn(t), a)
	eventually(t, "server B closes the second connection", func() bool {
		return len(b.silentCloses()) == 1
	})
	wantAllReach(t, servers, agent)

	// The third connection is healthy. It must still be there after a
	// probe would have closed it.
	time.Sleep(probeWait)
	wantAllReach(t, servers, agent)
	if !a.srv.IsClientConnectedForTest(agent.pub) {
		t.Error("server A has no connection for the agent")
	}
	if b.srv.IsClientConnectedForTest(agent.pub) {
		t.Error("server B still has a connection for the agent")
	}
	wantSilentCloses(t, a, 1)
	wantSilentCloses(t, b, 1)
	wantSilentCloses(t, c, 0)
}

func TestMeshManyAgentsMoveAtOnce(t *testing.T) {
	t.Parallel()
	const onA, onB = 20, 5
	servers := newMesh(t, "A", "B", "C")
	a, b := servers[0], servers[1]
	proxy := newFreezeProxy(t)

	var agents []*meshAgent
	var conns []*proxiedConn
	proxy.route(a.addr)
	for range onA {
		agents = append(agents, newMeshAgent(t, proxy.url(), agentOpts{}))
		c := proxy.nextConn(t)
		wantBackend(t, c, a)
		conns = append(conns, c)
	}
	proxy.route(b.addr)
	for range onB {
		agents = append(agents, newMeshAgent(t, proxy.url(), agentOpts{}))
		wantBackend(t, proxy.nextConn(t), b)
	}
	wantAllReach(t, servers, agents...)

	for _, c := range conns {
		c.freeze()
	}
	for _, c := range conns {
		c.dropClient()
	}
	for range onA {
		wantBackend(t, proxy.nextConn(t), b)
	}

	wantAllReach(t, servers, agents...)
	wantSilentCloses(t, a, onA)
	wantSilentCloses(t, b, 0)
}
