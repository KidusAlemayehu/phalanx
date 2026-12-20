package router

import (
	"sync"
	"testing"
	"time"

	"github.com/KidusAlemayehu/phalanx/internal/config"
)

func TestRouterRoundRobinAndPassiveHealth(t *testing.T) {
	r := NewRouter([]config.RouteConfig{
		{
			SNI:      "billing.internal",
			Backends: []string{"10.0.0.1:8080", "10.0.0.2:8080"},
		},
	})

	route, ok := r.Lookup("BILLING.internal.")
	if !ok {
		t.Fatal("expected normalized lookup to succeed")
	}

	now := time.Now()
	first := route.SelectOrder(now)[0].Addr
	second := route.SelectOrder(now)[0].Addr
	if first == second {
		t.Fatalf("expected round-robin to alternate, got %s twice", first)
	}

	// Eject first endpoint
	ep0 := route.Endpoints[0]
	for range 3 {
		ep0.MarkFailure(now, 3, 10*time.Second)
	}
	if ep0.IsHealthy(now) {
		t.Fatal("expected ep0 to be unhealthy after 3 failures")
	}

	for range 4 {
		order := route.SelectOrder(now)
		if len(order) != 1 || order[0].Addr != "10.0.0.2:8080" {
			t.Fatalf("expected only healthy endpoint 10.0.0.2:8080, got %v", order)
		}
	}

	// Cooldown expires
	afterCooldown := now.Add(11 * time.Second)
	if !ep0.IsHealthy(afterCooldown) {
		t.Fatal("expected ep0 to recover after cooldown")
	}
}

func TestRouterConcurrentUpdateAndLookup(t *testing.T) {
	r := NewRouter([]config.RouteConfig{
		{SNI: "a.local", Backends: []string{"127.0.0.1:8081"}},
	})

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 200 {
				if rt, ok := r.Lookup("a.local"); ok {
					_ = rt.SelectOrder(time.Now())
				}
			}
		}()
	}

	for i := range 20 {
		r.Update([]config.RouteConfig{
			{SNI: "a.local", Backends: []string{"127.0.0.1:8081", "127.0.0.1:8082"}},
		})
		if r.Version() < uint64(i+2) {
			t.Fatalf("expected monotonic version, got %d", r.Version())
		}
	}
	wg.Wait()
}
