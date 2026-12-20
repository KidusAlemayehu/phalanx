package router

import (
	"sync/atomic"
	"time"

	"github.com/KidusAlemayehu/phalanx/internal/config"
	"github.com/KidusAlemayehu/phalanx/internal/sni"
)

const (
	defaultFailureThreshold = 3
	defaultEjectCooldown    = 15 * time.Second
)

// Endpoint represents a single backend target with passive health tracking.
type Endpoint struct {
	Addr           string
	failures       atomic.Int32
	unhealthyUntil atomic.Int64
}

// IsHealthy reports whether the endpoint is currently eligible for routing.
func (e *Endpoint) IsHealthy(now time.Time) bool {
	until := e.unhealthyUntil.Load()
	return until == 0 || now.UnixNano() >= until
}

// MarkSuccess resets failure counters and marks the endpoint healthy.
func (e *Endpoint) MarkSuccess() {
	e.failures.Store(0)
	e.unhealthyUntil.Store(0)
}

// MarkFailure increments consecutive failures and ejects the endpoint after threshold.
func (e *Endpoint) MarkFailure(now time.Time, threshold int32, cooldown time.Duration) {
	if threshold <= 0 {
		threshold = defaultFailureThreshold
	}
	if cooldown <= 0 {
		cooldown = defaultEjectCooldown
	}
	if e.failures.Add(1) >= threshold {
		e.unhealthyUntil.Store(now.Add(cooldown).UnixNano())
	}
}

// Route holds the ordered endpoints and identity allowlist for a single SNI.
type Route struct {
	SNI       string
	Endpoints []*Endpoint
	Allow     []string
	counter   atomic.Uint64
}

// SelectOrder returns candidate endpoints in round-robin order, preferring healthy ones.
// If all endpoints are marked unhealthy, all endpoints are returned so traffic can recover.
func (r *Route) SelectOrder(now time.Time) []*Endpoint {
	n := len(r.Endpoints)
	if n == 0 {
		return nil
	}
	start := int((r.counter.Add(1) - 1) % uint64(n))

	healthy := make([]*Endpoint, 0, n)
	for i := range n {
		ep := r.Endpoints[(start+i)%n]
		if ep.IsHealthy(now) {
			healthy = append(healthy, ep)
		}
	}
	if len(healthy) > 0 {
		return healthy
	}

	all := make([]*Endpoint, 0, n)
	for i := range n {
		all = append(all, r.Endpoints[(start+i)%n])
	}
	return all
}

// RouteTable is an immutable snapshot of normalized SNI routes.
type RouteTable struct {
	Version uint64
	routes  map[string]*Route
}

// Lookup returns the route for a raw or normalized SNI.
func (t *RouteTable) Lookup(rawSNI string) (*Route, bool) {
	if t == nil {
		return nil, false
	}
	r, ok := t.routes[sni.Normalize(rawSNI)]
	return r, ok
}

// Router manages atomic swaps of immutable RouteTable snapshots.
type Router struct {
	table   atomic.Pointer[RouteTable]
	version atomic.Uint64
}

// NewRouter builds a Router initialized with the provided route configurations.
func NewRouter(routes []config.RouteConfig) *Router {
	r := &Router{}
	r.Update(routes)
	return r
}

// Update builds a new RouteTable off the hot path and publishes it atomically.
func (r *Router) Update(routes []config.RouteConfig) {
	m := make(map[string]*Route, len(routes))
	for _, rc := range routes {
		norm := sni.Normalize(rc.SNI)
		eps := make([]*Endpoint, 0, len(rc.Backends))
		for _, addr := range rc.Backends {
			eps = append(eps, &Endpoint{Addr: addr})
		}
		allow := make([]string, len(rc.Allow))
		copy(allow, rc.Allow)
		m[norm] = &Route{
			SNI:       norm,
			Endpoints: eps,
			Allow:     allow,
		}
	}

	ver := r.version.Add(1)
	r.table.Store(&RouteTable{
		Version: ver,
		routes:  m,
	})
}

// Lookup resolves a route from the current immutable RouteTable snapshot.
func (r *Router) Lookup(rawSNI string) (*Route, bool) {
	return r.table.Load().Lookup(rawSNI)
}

// Version returns the current published RouteTable version.
func (r *Router) Version() uint64 {
	t := r.table.Load()
	if t == nil {
		return 0
	}
	return t.Version
}
