package oauth2_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
)

type switchableLookup struct {
	gone   bool
	failed error
}

func (l *switchableLookup) model() oauth2.ModelLookup {
	return oauth2.ModelLookup{
		Client: func(_ context.Context, id string) (oauth2.Client, error) {
			if l.failed != nil {
				return nil, l.failed
			}
			if l.gone {
				return nil, nil
			}
			return registeredClient(id), nil
		},
		User: func(_ context.Context, id string) (oauth2.User, error) {
			if l.gone {
				return nil, nil
			}
			return applicationUser{id: id}, nil
		},
	}
}

func TestMemoryCodeStoreRefusesInvalidRecords(t *testing.T) {
	now := time.Unix(1000, 0)
	lookup := &switchableLookup{}
	s, err := oauth2.NewMemoryTokenStore(func() time.Time { return now }, lookup.model())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := oauth2.NewMemoryTokenStore(nil, lookup.model()); err == nil {
		t.Error("store without a clock")
	}
	read, _ := oauth2.ParseScope("read")
	sub := oauth2.GrantSubject{Client: registeredClient("app"), User: applicationUser{id: "u1"}, Scope: read}
	end := now.Add(time.Minute)
	code := oauth2.AuthorizationCode{GrantSubject: sub, Code: oauth2.MustSecret("code"), Challenge: oauth2.S256Challenge(oauth2.NewVerifier()), ChallengeMethod: "S256", RedirectURI: "https://app.example/cb", ExpiresAt: end}
	ctx := t.Context()
	for name, c := range map[string]oauth2.AuthorizationCode{
		"no code":   {GrantSubject: sub, ExpiresAt: end},
		"no user":   {GrantSubject: oauth2.GrantSubject{Client: sub.Client}, Code: oauth2.MustSecret("x"), ExpiresAt: end},
		"no client": {GrantSubject: oauth2.GrantSubject{User: sub.User}, Code: oauth2.MustSecret("x"), ExpiresAt: end},
		"bad actor": {GrantSubject: sub, Code: oauth2.MustSecret("x"), ExpiresAt: end, Actor: &oauth2.Actor{}},
	} {
		if err := s.SaveAuthorizationCode(ctx, c); err == nil {
			t.Error("code", name, "saved")
		}
	}
	if err := s.SaveAuthorizationCode(ctx, code); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveAuthorizationCode(ctx, code); err == nil {
		t.Error("code saved twice")
	}
	token := oauth2.Token{AccessTokenRequest: oauth2.AccessTokenRequest{GrantSubject: sub, ExpiresAt: &end}, AccessToken: oauth2.MustSecret("access")}
	other := token
	other.GrantSubject = oauth2.GrantSubject{Client: registeredClient("other"), User: sub.User, Scope: read}
	if r, err := s.ExchangeCode(ctx, "code", code, other); err != nil || r.Kind != oauth2.Refused {
		t.Error("another client's exchange", r.Kind, err)
	}
	noAccess := token
	noAccess.AccessToken = oauth2.Secret{}
	if _, err := s.ExchangeCode(ctx, "code", code, noAccess); err == nil {
		t.Error("exchange for a token without an access token")
	}
	lookup.gone = true
	if got, err := s.GetAuthorizationCode(ctx, "code"); got != nil || err != nil {
		t.Error("code for a removed client", got, err)
	}
	lookup.gone, lookup.failed = false, errors.New("directory down")
	if _, err := s.GetAuthorizationCode(ctx, "code"); err == nil {
		t.Error("lookup failure hidden")
	}
	lookup.failed = nil
	now = now.Add(time.Hour)
	if r, err := s.ExchangeCode(ctx, "code", code, token); err != nil || r.Kind != oauth2.Refused {
		t.Error("expired code exchanged", r.Kind, err)
	}
	if ok, err := s.ConsumeAuthorizationCode(ctx, "code"); !ok || err != nil {
		t.Error("consume", ok, err)
	}
	if ok, err := s.ConsumeAuthorizationCode(ctx, "code"); ok || err != nil {
		t.Error("second consume", ok, err)
	}
	if err := s.Save(ctx, noAccess); err == nil {
		t.Error("token without an access token saved")
	}
	if err := s.Save(ctx, oauth2.Token{AccessToken: oauth2.MustSecret("x")}); err == nil {
		t.Error("token without a subject saved")
	}
}

func TestMemoryDeviceStoreRefusesInvalidRecords(t *testing.T) {
	now := time.Unix(1000, 0)
	lookup := &switchableLookup{}
	s, _ := oauth2.NewMemoryTokenStore(func() time.Time { return now }, lookup.model())
	read, _ := oauth2.ParseScope("read")
	readWrite, _ := oauth2.ParseScope("read write")
	sub := oauth2.GrantSubject{Client: registeredClient("tv"), Scope: read}
	end := now.Add(time.Minute)
	device := oauth2.DeviceAuthorization{GrantSubject: sub, DeviceCode: oauth2.MustSecret("device"), UserCode: oauth2.MustSecret("USER"), ExpiresAt: end}
	ctx := t.Context()
	for name, d := range map[string]oauth2.DeviceAuthorization{
		"no device code":      {GrantSubject: sub, UserCode: oauth2.MustSecret("A"), ExpiresAt: end},
		"no user code":        {GrantSubject: sub, DeviceCode: oauth2.MustSecret("a"), ExpiresAt: end},
		"negative interval":   {GrantSubject: sub, DeviceCode: oauth2.MustSecret("a"), UserCode: oauth2.MustSecret("A"), Interval: -1, ExpiresAt: end},
		"approved by nobody":  {GrantSubject: sub, DeviceCode: oauth2.MustSecret("a"), UserCode: oauth2.MustSecret("A"), Authorized: true, ExpiresAt: end},
		"approved and denied": {GrantSubject: oauth2.GrantSubject{Client: sub.Client, User: applicationUser{id: "u"}, Scope: read}, DeviceCode: oauth2.MustSecret("a"), UserCode: oauth2.MustSecret("A"), Authorized: true, Denied: true, ExpiresAt: end},
		"no client":           {DeviceCode: oauth2.MustSecret("a"), UserCode: oauth2.MustSecret("A"), ExpiresAt: end},
	} {
		if err := s.SaveDeviceAuthorization(ctx, d); err == nil {
			t.Error("device", name, "saved")
		}
	}
	if err := s.SaveDeviceAuthorization(ctx, device); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveDeviceAuthorization(ctx, device); err == nil {
		t.Error("device saved twice")
	}
	key := oauth2.ByUserCode("USER")
	for name, err := range map[string]error{
		"nil approver":        s.ApproveDevice(ctx, key, nil, read),
		"approver named tv":   s.ApproveDevice(ctx, key, applicationUser{id: "tv"}, read),
		"wider scope":         s.ApproveDevice(ctx, key, applicationUser{id: "u"}, readWrite),
		"unknown device":      s.ApproveDevice(ctx, oauth2.ByUserCode("NOPE"), applicationUser{id: "u"}, read),
		"negative poll":       s.RecordDevicePoll(ctx, key, -time.Second),
		"poll unknown device": s.RecordDevicePoll(ctx, oauth2.ByUserCode("NOPE"), time.Second),
	} {
		if err == nil {
			t.Error(name, "accepted")
		}
	}
	token := oauth2.Token{AccessTokenRequest: oauth2.AccessTokenRequest{GrantSubject: oauth2.GrantSubject{Client: sub.Client, User: applicationUser{id: "u"}, Scope: read}, ExpiresAt: &end}, AccessToken: oauth2.MustSecret("access")}
	if r, err := s.ExchangeDeviceCode(ctx, "device", device, token); err != nil || r.Kind != oauth2.Refused {
		t.Error("undecided device exchanged", r.Kind, err)
	}
	lookup.gone = true
	if _, err := s.PollDevice(ctx, oauth2.ByDeviceCode("device"), "poll-1"); err == nil {
		t.Error("poll for a removed client")
	}
	if got, err := s.GetDeviceAuthorization(ctx, key); got != nil || err != nil {
		t.Error("device for a removed client", got, err)
	}
	lookup.gone = false
	if err := s.DenyDevice(ctx, key); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PollDevice(ctx, oauth2.ByDeviceCode("device"), "poll-2"); err == nil {
		t.Error("poll of a denied device succeeded")
	}
	if ok, err := s.ConsumeDeviceAuthorization(ctx, oauth2.ByUserCode("NOPE")); ok || err != nil {
		t.Error("consumed an unknown device", ok, err)
	}
}
