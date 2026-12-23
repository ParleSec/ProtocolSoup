// Package ratelimit bounds how many requests a service accepts from each of
// its clients.
package ratelimit

import (
	"fmt"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/ParleSec/ProtocolSoup/internal/clientaddr"
)

// Limiter allows each client network a number of requests per window.
type Limiter struct {
	clients *clientaddr.Resolver
	limit   int
	window  time.Duration
	now     func() time.Time

	mu       sync.Mutex
	requests map[string][]time.Time // admitted requests still inside the window, by client network
	swept    time.Time              // when networks with nothing left in the window were last removed
}

// New creates a limiter that admits limit requests per window from each
// client network, as clients tells clients apart.
func New(limit int, window time.Duration, clients *clientaddr.Resolver) *Limiter {
	return &Limiter{
		clients:  clients,
		limit:    limit,
		window:   window,
		now:      time.Now,
		requests: make(map[string][]time.Time),
	}
}

// Limit returns middleware that counts each request under the network of the
// client that sent it and refuses the ones over the limit with 429 Too Many
// Requests, saying why and when to retry (RFC 6585 Section 4).
//
// Two kinds of request have no client to be counted under, and pass:
//
//   - What this host asks of itself. If it were counted, every page the
//     frontend runtime renders would draw on one allowance, and page traffic
//     alone could spend it.
//   - What the deployment's own services ask, from the networks the
//     deployment names. Such a service acts for many clients from one address
//     and limits them itself; counted here, they would share one allowance.
func (l *Limiter) Limit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if l.clients.SentByThisHost(r) || l.clients.SentByOwnService(r) {
			next.ServeHTTP(w, r)
			return
		}

		retryAfter, admitted := l.admit(l.clients.Network(r), l.now())
		if !admitted {
			seconds := int(retryAfter / time.Second)
			if retryAfter%time.Second != 0 {
				seconds++
			}
			w.Header().Set("Retry-After", strconv.Itoa(seconds))
			w.Header().Set("Cache-Control", "no-store")
			http.Error(w, fmt.Sprintf(
				"Rate limit exceeded: this network has sent %d requests in the last %s, the most this service accepts. Retry in %d seconds.",
				l.limit, l.window, seconds,
			), http.StatusTooManyRequests)
			return
		}

		next.ServeHTTP(w, r)
	})
}

// admit records a request from network at now, or reports how long until the
// network's oldest counted request leaves the window.
func (l *Limiter) admit(network string, now time.Time) (time.Duration, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()

	cutoff := now.Add(-l.window)
	if now.Sub(l.swept) >= l.window {
		// A network is kept only while a request of its own is in the window.
		for key, times := range l.requests {
			if len(times) == 0 || !times[len(times)-1].After(cutoff) {
				delete(l.requests, key)
			}
		}
		l.swept = now
	}

	times := l.requests[network]
	expired := 0
	for expired < len(times) && !times[expired].After(cutoff) {
		expired++
	}
	times = times[expired:]

	if len(times) >= l.limit {
		l.requests[network] = times
		return times[0].Add(l.window).Sub(now), false
	}
	l.requests[network] = append(times, now)
	return 0, true
}
