// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

import (
	"slices"
	"sync"

	"tailscale.com/derp/derphttp"
)

// DERPState is a snapshot of this node's DERP connections.
type DERPState struct {
	// HomeRegionID is the node's home DERP region, which peers use to
	// reach it, or 0 if it has none.
	HomeRegionID int
	// Regions holds the DERP regions the node has a connection to, or is
	// connecting to, sorted by region ID.
	Regions []DERPRegionState
}

// DERPRegionState is the state of this node's connection to one DERP
// region.
type DERPRegionState struct {
	RegionID int
	// Connected is whether the connection is up and the DERP server has
	// accepted this node. The server only delivers packets from other
	// nodes while this node is connected.
	Connected bool
	// Err is the most recent error connecting to or reading from the
	// region. It is cleared when the connection comes up.
	Err error
}

// HomeRegion returns the state of the connection to the home region, if
// there is one.
func (s DERPState) HomeRegion() (DERPRegionState, bool) {
	for _, r := range s.Regions {
		if r.RegionID == s.HomeRegionID {
			return r, s.HomeRegionID != 0
		}
	}
	return DERPRegionState{}, false
}

// derpStateTracker tracks DERPState and reports changes to a callback.
//
// Lock order: Conn.mu, then derpStateTracker.mu.
type derpStateTracker struct {
	// mu is held while calling fn, so that it sees changes in order.
	mu      sync.Mutex
	fn      func(DERPState)
	home    int
	regions map[int]*derpRegionConn
}

type derpRegionConn struct {
	// dc is the connection the state belongs to. Updates from an older
	// connection to the same region are ignored.
	dc        *derphttp.Client
	connected bool
	err       error
}

func (t *derpStateTracker) setCallback(fn func(DERPState)) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.fn = fn
	t.notifyLocked()
}

func (t *derpStateTracker) state() DERPState {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.stateLocked()
}

func (t *derpStateTracker) stateLocked() DERPState {
	s := DERPState{HomeRegionID: t.home}
	for id, r := range t.regions {
		s.Regions = append(s.Regions, DERPRegionState{
			RegionID:  id,
			Connected: r.connected,
			Err:       r.err,
		})
	}
	slices.SortFunc(s.Regions, func(a, b DERPRegionState) int {
		return a.RegionID - b.RegionID
	})
	return s
}

func (t *derpStateTracker) notifyLocked() {
	if t.fn != nil {
		t.fn(t.stateLocked())
	}
}

func (t *derpStateTracker) setHome(regionID int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.home == regionID {
		return
	}
	t.home = regionID
	t.notifyLocked()
}

// addRegion records a new connection to a DERP region.
func (t *derpStateTracker) addRegion(regionID int, dc *derphttp.Client) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.regions == nil {
		t.regions = make(map[int]*derpRegionConn)
	}
	t.regions[regionID] = &derpRegionConn{dc: dc}
	t.notifyLocked()
}

// removeRegion records that the connection to a DERP region was closed.
func (t *derpStateTracker) removeRegion(regionID int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.regions[regionID]; !ok {
		return
	}
	delete(t.regions, regionID)
	t.notifyLocked()
}

// setConnected records that the connection dc to a DERP region came up
// (err == nil) or failed.
func (t *derpStateTracker) setConnected(regionID int, dc *derphttp.Client, err error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	r, ok := t.regions[regionID]
	if !ok || r.dc != dc {
		return
	}
	connected := err == nil
	if r.connected == connected && r.err == err {
		return
	}
	r.connected = connected
	r.err = err
	t.notifyLocked()
}
