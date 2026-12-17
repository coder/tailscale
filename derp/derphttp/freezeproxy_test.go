// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package derphttp

import (
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// freezeProxy is a TCP proxy that stands in for a load balancer in front of
// several servers. A test chooses the server each new connection goes to,
// and can freeze a connection so that neither side learns it is dead.
type freezeProxy struct {
	ln       net.Listener
	accepted chan *proxiedConn

	mu      sync.Mutex
	backend string
	conns   []*proxiedConn
}

type proxiedConn struct {
	backend string
	client  net.Conn
	server  net.Conn
	frozen  atomic.Bool
	copying sync.WaitGroup
}

func newFreezeProxy(t *testing.T) *freezeProxy {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &freezeProxy{ln: ln, accepted: make(chan *proxiedConn, 256)}
	t.Cleanup(p.close)
	go p.serve()
	return p
}

func (p *freezeProxy) url() string { return "http://" + p.ln.Addr().String() }

// route sends every later connection to backend.
func (p *freezeProxy) route(backend string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.backend = backend
}

// nextConn returns the next connection the proxy has passed to a server.
func (p *freezeProxy) nextConn(t *testing.T) *proxiedConn {
	t.Helper()
	select {
	case c := <-p.accepted:
		return c
	case <-time.After(eventuallyWait):
		t.Fatal("timed out waiting for a connection through the proxy")
		return nil
	}
}

func (p *freezeProxy) serve() {
	for {
		client, err := p.ln.Accept()
		if err != nil {
			return
		}
		p.mu.Lock()
		backend := p.backend
		p.mu.Unlock()
		server, err := net.Dial("tcp4", backend)
		if err != nil {
			client.Close()
			continue
		}
		c := &proxiedConn{backend: backend, client: client, server: server}
		p.mu.Lock()
		p.conns = append(p.conns, c)
		p.mu.Unlock()
		c.copying.Add(2)
		go c.copy(server, client)
		go c.copy(client, server)
		p.accepted <- c
	}
}

func (p *freezeProxy) close() {
	p.ln.Close()
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range p.conns {
		c.close()
	}
}

func (c *proxiedConn) copy(dst, src net.Conn) {
	defer c.copying.Done()
	buf := make([]byte, 32<<10)
	for {
		n, err := src.Read(buf)
		if c.frozen.Load() {
			return
		}
		if n > 0 {
			if _, werr := dst.Write(buf[:n]); werr != nil {
				c.close()
				return
			}
		}
		if err != nil {
			c.close()
			return
		}
	}
}

// freeze stops passing bytes in both directions and leaves both sockets
// open. The server sees no close, and its small writes still succeed
// because the kernel accepts them.
func (c *proxiedConn) freeze() {
	c.frozen.Store(true)
	c.client.SetReadDeadline(time.Now())
	c.server.SetReadDeadline(time.Now())
	c.copying.Wait()
}

// dropClient closes the client's side only, so the client reconnects.
func (c *proxiedConn) dropClient() { c.client.Close() }

func (c *proxiedConn) close() {
	c.client.Close()
	c.server.Close()
}
