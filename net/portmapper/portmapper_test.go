// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package portmapper

import (
	"context"
	"os"
	"reflect"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

func TestCreateOrGetMapping(t *testing.T) {
	if v, _ := strconv.ParseBool(os.Getenv("HIT_NETWORK")); !v {
		t.Skip("skipping test without HIT_NETWORK=1")
	}
	c := NewClient(t.Logf, nil, nil, nil)
	defer c.Close()
	c.SetLocalPort(1234)
	for i := 0; i < 2; i++ {
		if i > 0 {
			time.Sleep(100 * time.Millisecond)
		}
		ext, err := c.createOrGetMapping(context.Background())
		t.Logf("Got: %v, %v", ext, err)
	}
}

func TestClientProbe(t *testing.T) {
	if v, _ := strconv.ParseBool(os.Getenv("HIT_NETWORK")); !v {
		t.Skip("skipping test without HIT_NETWORK=1")
	}
	c := NewClient(t.Logf, nil, nil, nil)
	defer c.Close()
	for i := 0; i < 3; i++ {
		if i > 0 {
			time.Sleep(100 * time.Millisecond)
		}
		res, err := c.Probe(context.Background())
		t.Logf("Got(t=%dms): %+v, %v", i*100, res, err)
	}
}

func TestClientProbeThenMap(t *testing.T) {
	if v, _ := strconv.ParseBool(os.Getenv("HIT_NETWORK")); !v {
		t.Skip("skipping test without HIT_NETWORK=1")
	}
	c := NewClient(t.Logf, nil, nil, nil)
	defer c.Close()
	c.SetLocalPort(1234)
	res, err := c.Probe(context.Background())
	t.Logf("Probe: %+v, %v", res, err)
	ext, err := c.createOrGetMapping(context.Background())
	t.Logf("createOrGetMapping: %v, %v", ext, err)
}

func TestProbeCallerDeadline(t *testing.T) {
	c := NewClient(t.Logf, nil, &DebugKnobs{DisablePMP: true, DisablePCP: true, DisableUPnP: true}, nil)
	defer c.Close()
	c.SetGatewayLookupFunc(testIPAndGateway)
	ctx, cancel := context.WithTimeout(t.Context(), portMapServiceTimeout/10)
	defer cancel()
	if _, err := c.Probe(ctx); err != context.DeadlineExceeded {
		t.Fatalf("Probe: got %v, want caller deadline exceeded", err)
	}
	if !c.lastProbe.IsZero() {
		t.Fatal("interrupted probe cached as complete")
	}
	// The probe's own timeout still means that no service responded.
	if res, err := c.Probe(t.Context()); err != nil || res != (ProbeResult{}) {
		t.Fatalf("unanswered probe: got %+v, %v; want empty result, nil", res, err)
	}
}

func TestProbeIntegration(t *testing.T) {
	igd, err := NewTestIGD(t.Logf, TestIGDOptions{PMP: true, PCP: true, UPnP: true})
	if err != nil {
		t.Fatal(err)
	}
	defer igd.Close()

	c := newTestClient(t, igd)
	t.Logf("Listening on pxp=%v, upnp=%v", c.testPxPPort, c.testUPnPPort)
	defer c.Close()

	res, err := c.Probe(context.Background())
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if !res.UPnP {
		t.Errorf("didn't detect UPnP")
	}
	st := igd.stats()
	want := igdCounters{
		numUPnPDiscoRecv:     1,
		numPMPRecv:           1,
		numPCPRecv:           1,
		numPCPDiscoRecv:      1,
		numPMPPublicAddrRecv: 1,
	}
	if !reflect.DeepEqual(st, want) {
		t.Errorf("unexpected stats:\n got: %+v\nwant: %+v", st, want)
	}

	t.Logf("Probe: %+v", res)
	t.Logf("IGD stats: %+v", st)
	// TODO(bradfitz): finish
}

func TestPCPIntegration(t *testing.T) {
	igd, err := NewTestIGD(t.Logf, TestIGDOptions{PMP: false, PCP: true, UPnP: false})
	if err != nil {
		t.Fatal(err)
	}
	defer igd.Close()

	c := newTestClient(t, igd)
	defer c.Close()
	res, err := c.Probe(context.Background())
	if err != nil {
		t.Fatalf("probe failed: %v", err)
	}
	if res.UPnP || res.PMP {
		t.Errorf("probe unexpectedly saw upnp or pmp: %+v", res)
	}
	if !res.PCP {
		t.Fatalf("probe did not see pcp: %+v", res)
	}

	external, err := c.createOrGetMapping(context.Background())
	if err != nil {
		t.Fatalf("failed to get mapping: %v", err)
	}
	if !external.IsValid() {
		t.Errorf("got zero IP, expected non-zero")
	}
	if c.mapping == nil {
		t.Errorf("got nil mapping after successful createOrGetMapping")
	}
}

type fakeMapping struct {
	mapping
	released atomic.Bool
}

func (m *fakeMapping) Release(context.Context) { m.released.Store(true) }

func TestSetMappingLockedReleasesAfterClose(t *testing.T) {
	t.Parallel()
	c := NewClient(t.Logf, nil, nil, nil)
	c.Close()
	m := new(fakeMapping)
	c.mu.Lock()
	installed := c.setMappingLocked(m)
	c.mu.Unlock()
	if installed || c.mapping != nil || !m.released.Load() {
		t.Errorf("setMappingLocked after Close: installed=%v, mapping=%v, released=%v; want false, nil, true",
			installed, c.mapping, m.released.Load())
	}
}

func TestNoMappingAttemptAfterClose(t *testing.T) {
	t.Parallel()
	c := NewClient(t.Logf, nil, nil, nil)
	c.Close()
	c.GetCachedMappingOrStartCreatingOne(context.Background())
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.runningCreate {
		t.Error("mapping attempt started after Close")
	}
}
