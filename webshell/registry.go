package webshell

import (
	"context"
	"sync"
)

// SessionLocker serializes operations per foothold session; many webshells
// (and some PHP session-based shells) are not concurrency-safe.
type SessionLocker struct {
	mu sync.Mutex
	ch map[int64]chan struct{}
}

// NewSessionLocker creates an empty locker.
func NewSessionLocker() *SessionLocker {
	return &SessionLocker{ch: make(map[int64]chan struct{})}
}

func (l *SessionLocker) channel(key int64) chan struct{} {
	l.mu.Lock()
	defer l.mu.Unlock()
	c := l.ch[key]
	if c == nil {
		c = make(chan struct{}, 1)
		l.ch[key] = c
	}
	return c
}

// Lock acquires the mutex for key and returns an unlock function.
func (l *SessionLocker) Lock(key int64) func() {
	c := l.channel(key)
	c <- struct{}{}
	return func() { <-c }
}

// WithLock runs fn while holding the session lock, respecting ctx cancellation
// while waiting for the lock.
func (l *SessionLocker) WithLock(ctx context.Context, key int64, fn func() error) error {
	c := l.channel(key)
	select {
	case c <- struct{}{}:
		defer func() { <-c }()
		return fn()
	case <-ctx.Done():
		return ctx.Err()
	}
}
