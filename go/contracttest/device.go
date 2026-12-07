package contracttest

import (
	"context"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
)

// DeviceStore is the adapter surface used by a verification page and device
// grant. The factory must supply a fresh store, a resolvable client and user,
// and the store's injected clock.
type DeviceStore interface {
	SaveDeviceAuthorization(context.Context, oauth2.DeviceAuthorization) error
	GetDeviceAuthorization(context.Context, oauth2.DeviceKey) (*oauth2.DeviceAuthorization, error)
	ConsumeDeviceAuthorization(context.Context, oauth2.DeviceKey) (bool, error)
	ApproveDevice(context.Context, oauth2.DeviceKey, oauth2.User, oauth2.Scope) error
	DenyDevice(context.Context, oauth2.DeviceKey) error
	RecordDevicePoll(context.Context, oauth2.DeviceKey, time.Duration) error
}

type deviceCase struct {
	store        DeviceStore
	sub          oauth2.GrantSubject
	now          oauth2.Clock
	device, user oauth2.DeviceKey
}

func (f deviceCase) save(t *testing.T, expiry time.Time) {
	t.Helper()
	err := f.store.SaveDeviceAuthorization(t.Context(), oauth2.DeviceAuthorization{
		GrantSubject: oauth2.GrantSubject{Client: f.sub.Client, Scope: fixtureScope("read write")},
		DeviceCode:   oauth2.MustSecret("device-secret"), UserCode: oauth2.MustSecret("user-code"), Interval: 5 * time.Second, ExpiresAt: expiry,
	})
	if err != nil {
		t.Fatal(err)
	}
}
func (f deviceCase) get(t *testing.T, k oauth2.DeviceKey) *oauth2.DeviceAuthorization {
	t.Helper()
	d, err := f.store.GetDeviceAuthorization(t.Context(), k)
	if err != nil {
		t.Fatal(err)
	}
	return d
}
func (f deviceCase) approve(ctx context.Context, k oauth2.DeviceKey) error {
	return f.store.ApproveDevice(ctx, k, f.sub.User, fixtureScope("read"))
}
func (f deviceCase) checkAbsent(t *testing.T) {
	t.Helper()
	if f.get(t, f.device) != nil || f.get(t, f.user) != nil {
		t.Fatal("a consumed authorization remains reachable")
	}
}

// DeviceAuthorizations exercises the shared device-authorization-service
// contract IDs for persistence, user decisions, polling and concurrent claims.
func DeviceAuthorizations(t *testing.T, factory func(*testing.T) (DeviceStore, oauth2.GrantSubject, oauth2.Clock)) {
	run := func(id string, test func(*testing.T, deviceCase)) {
		t.Run("[contract:device-authorization-service/"+id+"]", func(t *testing.T) {
			s, sub, now := factory(t)
			test(t, deviceCase{s, sub, now, oauth2.ByDeviceCode("device-secret"), oauth2.ByUserCode("user-code")})
		})
	}
	for _, tc := range []struct {
		id     string
		byUser bool
	}{{"save-lookup-device-code", false}, {"save-lookup-user-code", true}} {
		run(tc.id, func(t *testing.T, f deviceCase) {
			expiry := f.now().Add(time.Hour)
			f.save(t, expiry)
			key := f.device
			if tc.byUser {
				key = f.user
			}
			d := f.get(t, key)
			if d == nil || d.Client.ClientID() != f.sub.Client.ClientID() || !slices.Equal(d.Scope.Tokens(), []string{"read", "write"}) || d.Authorized || d.Denied || !d.ExpiresAt.Equal(expiry) || d.Interval != 5*time.Second {
				t.Fatal("device authorization did not round-trip")
			}
			if tc.byUser && d.UserCode.Expose() != "user-code" || !tc.byUser && d.DeviceCode.Expose() != "device-secret" {
				t.Fatal("lookup lost the presented key")
			}
		})
	}
	run("getbydevicecode-getbyusercode-return-undefined-unknown", func(t *testing.T, f deviceCase) { f.checkAbsent(t) })
	run("getbydevicecode-getbyusercode-find-nothing-by-placeholder", func(t *testing.T, f deviceCase) {
		f.save(t, f.now().Add(time.Hour))
		for _, k := range []oauth2.DeviceKey{oauth2.ByDeviceCode(oauth2.SecretPlaceholder), oauth2.ByUserCode(oauth2.SecretPlaceholder)} {
			if f.get(t, k) != nil {
				t.Fatal("placeholder found a device authorization")
			}
		}
	})
	for _, tc := range []struct {
		id           string
		byUser, deny bool
	}{
		{"approve-marks-authorization-approving-user", false, false}, {"approve-by-user-code", true, false}, {"approve-by-device-code", false, false}, {"deny-marks-authorization-denied", false, true}, {"deny-by-user-code", true, true},
	} {
		run(tc.id, func(t *testing.T, f deviceCase) {
			f.save(t, f.now().Add(time.Hour))
			key := f.device
			if tc.byUser {
				key = f.user
			}
			var err error
			if tc.deny {
				err = f.store.DenyDevice(t.Context(), key)
			} else {
				err = f.approve(t.Context(), key)
			}
			if err != nil {
				t.Fatal(err)
			}
			for _, key := range []oauth2.DeviceKey{f.device, f.user} {
				d := f.get(t, key)
				if d == nil || d.Denied != tc.deny || d.Authorized == tc.deny {
					t.Fatal("decision did not reach both indexes")
				}
				if !tc.deny && (d.User == nil || d.User.UserID() != f.sub.User.UserID() || !slices.Equal(d.Scope.Tokens(), []string{"read"})) {
					t.Fatal("stored wrong resource owner or consent")
				}
			}
		})
	}
	for _, id := range []string{"updatelastpolled-records-poll-time", "updatelastpolled-by-device-code"} {
		run(id, func(t *testing.T, f deviceCase) {
			f.save(t, f.now().Add(time.Hour))
			if err := f.store.RecordDevicePoll(t.Context(), f.device, 11*time.Second); err != nil {
				t.Fatal(err)
			}
			d := f.get(t, f.user)
			if d == nil || d.LastPolled == nil || !d.LastPolled.Equal(f.now()) || d.Interval != 11*time.Second {
				t.Fatal("poll not persisted")
			}
		})
	}
	for _, tc := range []struct {
		id              string
		byUser, approve bool
	}{
		{"revoke-answers-true-only-call", false, false}, {"revoke-device-code-clears-both", false, false}, {"revoke-user-code-clears-both", true, false}, {"revoke-answers-true-once-across", false, false}, {"revoke-user-code-consumes-device-code", true, true},
	} {
		run(tc.id, func(t *testing.T, f deviceCase) {
			ctx := t.Context()
			f.save(t, f.now().Add(time.Hour))
			if tc.approve {
				if err := f.approve(ctx, f.device); err != nil {
					t.Fatal(err)
				}
			}
			first, other := f.device, f.user
			if tc.byUser {
				first, other = other, first
			}
			for i, key := range []oauth2.DeviceKey{first, other, first} {
				ok, err := f.store.ConsumeDeviceAuthorization(ctx, key)
				if err != nil || ok != (i == 0) {
					t.Fatalf("consume %d: %t, %v", i, ok, err)
				}
			}
			f.checkAbsent(t)
		})
	}
	for _, tc := range []struct {
		id, state string
		deny      bool
	}{
		{"approve-refuses-authorization-was-already", "claimed", false}, {"deny-refuses-authorization-was-already", "claimed", true}, {"approve-refuses-authorization-user-already", "approved", false}, {"approve-refuses-denied-authorization-which", "denied", false}, {"deny-refuses-approved-authorization-which", "approved", true}, {"approve-refuses-expired-authorization", "expired", false}, {"deny-refuses-expired-authorization", "expired", true},
	} {
		run(tc.id, func(t *testing.T, f deviceCase) {
			ctx := t.Context()
			expiry := f.now().Add(time.Hour)
			if tc.state == "expired" {
				expiry = f.now()
			}
			f.save(t, expiry)
			var err error
			switch tc.state {
			case "claimed":
				_, err = f.store.ConsumeDeviceAuthorization(ctx, f.device)
			case "denied":
				err = f.store.DenyDevice(ctx, f.device)
			case "approved":
				err = f.approve(ctx, f.device)
			}
			if err != nil {
				t.Fatal(err)
			}
			if tc.deny {
				err = f.store.DenyDevice(ctx, f.user)
			} else {
				err = f.store.ApproveDevice(ctx, f.user, f.sub.User, fixtureScope("write"))
			}
			if err == nil {
				t.Fatal("accepted decision for a closed authorization")
			}
			if tc.state == "claimed" {
				f.checkAbsent(t)
				return
			}
			d := f.get(t, f.device)
			if tc.state == "approved" && (d == nil || !d.Authorized || d.Denied || !slices.Equal(d.Scope.Tokens(), []string{"read"})) || tc.state == "denied" && (d == nil || !d.Denied || d.Authorized) {
				t.Fatal("changed an earlier decision")
			}
		})
	}
	for _, tc := range []struct {
		id      string
		approve bool
	}{{"revoke-answers-true-exactly-n", false}, {"approve-takes-effect-exactly-n", true}} {
		run(tc.id, func(t *testing.T, f deviceCase) {
			f.save(t, f.now().Add(time.Hour))
			ctx := t.Context()
			start := make(chan struct{})
			results := make(chan bool, 8)
			for i := range 8 {
				key := f.user
				if i%2 == 0 {
					key = f.device
				}
				go func() {
					<-start
					if tc.approve {
						results <- f.approve(ctx, key) == nil
						return
					}
					ok, err := f.store.ConsumeDeviceAuthorization(ctx, key)
					if err != nil {
						t.Error(err)
					}
					results <- ok
				}()
			}
			close(start)
			wins := 0
			for range 8 {
				if <-results {
					wins++
				}
			}
			if wins != 1 {
				t.Fatalf("%d winners", wins)
			}
			if tc.approve {
				d := f.get(t, f.device)
				if d == nil || !d.Authorized || d.User.UserID() != f.sub.User.UserID() {
					t.Fatal("winning approval was lost")
				}
			} else {
				f.checkAbsent(t)
			}
		})
	}
	run("approve-racing-claim-never-restores", func(t *testing.T, f deviceCase) {
		f.save(t, f.now().Add(time.Hour))
		ctx := t.Context()
		var wg sync.WaitGroup
		start := make(chan struct{})
		wg.Go(func() { <-start; _ = f.approve(ctx, f.user) })
		wg.Go(func() {
			<-start
			ok, err := f.store.ConsumeDeviceAuthorization(ctx, f.device)
			if err != nil || !ok {
				t.Error("claim lost", err)
			}
		})
		close(start)
		wg.Wait()
		f.checkAbsent(t)
	})
}

func fixtureScope(raw string) oauth2.Scope {
	s, err := oauth2.ParseScope(raw)
	if err != nil {
		panic(err)
	}
	return s
}
