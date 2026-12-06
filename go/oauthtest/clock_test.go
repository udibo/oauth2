package oauthtest_test

import (
	"sync"
	"testing"
	"time"

	"github.com/udibo/oauth2/go/oauthtest"
)

func TestManualClock(t *testing.T) {
	start := time.Unix(100, 0)
	c := oauthtest.NewManualClock(start)
	var workers sync.WaitGroup
	for range 12 {
		workers.Go(func() {
			for range 20 {
				if err := c.Advance(time.Millisecond); err != nil {
					t.Error(err)
				}
				_ = c.Now()
			}
		})
	}
	workers.Wait()
	if err := c.Advance(-1); err == nil || !c.Now().Equal(start.Add(240*time.Millisecond)) {
		t.Fatal("non-atomic or negative advance")
	}
	c.Set(start.Add(-time.Hour))
	if !c.Now().Equal(start.Add(-time.Hour)) {
		t.Fatal("clock rollback")
	}
}
