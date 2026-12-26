//go:build cgo

package contracttest_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/udibo/oauth2/go/identity"
)

var _ identity.PasswordAccounts = (*identity.Service[map[string]json.RawMessage, account])(nil)

func TestIdentityPasswordService(t *testing.T) {
	f := identityUserFixture(t)
	ctx := t.Context()
	now := func() time.Time { return time.Unix(100, 0) }
	flow := identity.TokenFlow{Clock: now, Store: identity.NewMemoryTokenFlowStore()}
	var message identity.DeliveryMessage
	var waited time.Duration
	cfg := identity.ServiceOptions[profile, account]{
		Users: f.Store, Imported: f.Imported, LegacyVerifiers: []identity.LegacyPasswordVerifier{identity.PBKDF2Verifier{}},
		Passwords: identity.PBKDF2PasswordHasher{Iterations: 10}, Clock: now, FailedSignInFloor: &testFloor,
		Wait: func(_ context.Context, d time.Duration) error { waited = d; return nil },
		Mail: &identity.MailOptions{Tokens: flow, Deliver: func(_ context.Context, m identity.DeliveryMessage) error { message = m; return nil }},
	}
	s, err := identity.NewService(cfg)
	if err != nil {
		t.Fatal(err)
	}
	p := f.Profile(1)
	if id, err := s.SignUp(ctx, "🙂🙂🙂", p.Profile); id != "" || err == nil {
		t.Fatal("accepted short password", err)
	}
	id, err := s.SignUp(ctx, "🙂🙂🙂🙂", p.Profile)
	if err != nil || id == "" {
		t.Fatal("signup", err)
	}
	check := func(identifier, password, want string) {
		t.Helper()
		waited = 0
		got, err := s.SignIn(ctx, identifier, password)
		if err != nil || got != want {
			t.Fatal("sign-in", got, err)
		}
		if (got == "" && !heldToFloor(waited)) || (got != "" && waited != 0) {
			t.Fatal("wrong rejection floor", waited)
		}
	}
	check("\ufeff "+p.Identifier+" ", "🙂🙂🙂🙂", id)
	check("missing", "wrong", "")
	check(p.Identifier, "wrong", "")
	const oldHash = "pbkdf2_sha256$100000$saltysaltZ12$EQSwFOiYCoPexswCmQxKexbKLdLHxTCke89Wx+gNvTs="
	const importedPassword = "correct horse battery staple"
	f.SetImported(id, oldHash)
	check(p.Identifier, importedPassword, "")
	f.RemoveCredential(id)
	check(p.Identifier, importedPassword, id)
	hash, err := f.Imported.GetLegacyCredential(ctx, id)
	if err != nil || hash != nil {
		t.Fatal("import remained after upgrade", err)
	}
	check(p.Identifier, importedPassword, id)
	if err := s.RequestPasswordReset(ctx, p.Email); err != nil || message.To != p.Email {
		t.Fatal("delivery", err)
	}
	reset := message.Token
	if got, err := s.ResetPassword(ctx, reset.Expose(), "weak"); got != "" || err == nil {
		t.Fatal("weak reset password", err)
	}
	f.SetEmail(id, "updated@example.invalid")
	if got, err := s.ResetPassword(ctx, reset.Expose(), "new password"); got != "" || err != nil {
		t.Fatal("address mismatch", err)
	}
	f.SetEmail(id, p.Email)
	session := f.StartSession(id)
	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			got, err := s.ResetPassword(ctx, reset.Expose(), "new password")
			if err != nil {
				t.Error(err)
			}
			if got != "" {
				if got != id {
					t.Error("reset answered another account", got)
				}
				wins.Add(1)
			}
		})
	}
	wg.Wait()
	if wins.Load() != 1 || f.SessionLive(session) {
		t.Fatal("reset winners or live session", wins.Load())
	}
	check(p.Identifier, importedPassword, "")
	check(p.Identifier, "new password", id)
	if err := s.RequestEmailVerification(ctx, id, p.Email); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		session string
		status  identity.VerifyEmailStatus
	}{{"", identity.VerifyEmailSignInRequired}, {"other", identity.VerifyEmailWrongAccount}} {
		got, err := s.VerifyEmail(ctx, message.Token.Expose(), tc.session)
		if err != nil || got != (identity.VerifyEmailResult{Status: tc.status}) || f.EmailVerified(id) {
			t.Fatal("verification ownership", got, err)
		}
	}
	if got, err := s.VerifyEmail(ctx, message.Token.Expose(), id); got.Status != identity.VerifyEmailSuccess || got.UserID != id || err != nil || !f.EmailVerified(id) {
		t.Fatal("verification", got, err)
	}
	if got, err := s.VerifyEmail(ctx, message.Token.Expose(), id); got != (identity.VerifyEmailResult{Status: identity.VerifyEmailInvalid}) || err != nil {
		t.Fatal("verification replay", got, err)
	}
}

func TestIdentityUpgradeLosesToReset(t *testing.T) {
	f := identityUserFixture(t)
	ctx := t.Context()
	entered, release := make(chan struct{}), make(chan struct{})
	hash := gatedHasher{PBKDF2PasswordHasher: identity.PBKDF2PasswordHasher{Iterations: 10}, entered: entered, release: release}
	s, err := identity.NewService(identity.ServiceOptions[profile, account]{
		Users: f.Store, Clock: func() time.Time { return time.Unix(1, 0) }, Passwords: hash, FailedSignInFloor: new(time.Duration),
		Imported: f.Imported, LegacyVerifiers: []identity.LegacyPasswordVerifier{identity.PBKDF2Verifier{}},
	})
	if err != nil {
		t.Fatal(err)
	}
	p := f.Profile(1)
	u, err := f.Store.Create(ctx, p.Profile, identity.PasswordCredential{})
	if err != nil {
		t.Fatal(err)
	}
	f.RemoveCredential(u.id)
	f.SetImported(u.id, "pbkdf2_sha256$100000$saltysaltZ12$EQSwFOiYCoPexswCmQxKexbKLdLHxTCke89Wx+gNvTs=")
	result := make(chan string, 1)
	go func() {
		id, err := s.SignIn(ctx, p.Identifier, "correct horse battery staple")
		if err != nil {
			t.Error(err)
		}
		result <- id
	}()
	<-entered
	newPassword, err := hash.PBKDF2PasswordHasher.Hash(ctx, "reset password")
	if err == nil {
		_, err = f.Store.ResetCredential(ctx, u.id, newPassword)
	}
	close(release)
	if err != nil {
		t.Fatal(err)
	}
	if got := <-result; got != "" {
		t.Fatal("stale imported hash authenticated after reset", got)
	}
}

type gatedHasher struct {
	identity.PBKDF2PasswordHasher
	entered, release chan struct{}
}

func (h gatedHasher) Hash(ctx context.Context, p string) (identity.PasswordCredential, error) {
	if strings.HasPrefix(p, "correct horse") {
		close(h.entered)
		<-h.release
	}
	return h.PBKDF2PasswordHasher.Hash(ctx, p)
}

// Adapt only profile creation. The handler and service use the same account store.
type jsonAccounts struct {
	identity.UserStore[profile, account]
}

func (a jsonAccounts) Create(ctx context.Context, p map[string]json.RawMessage, c identity.PasswordCredential) (account, error) {
	var login, email string
	if err := json.Unmarshal(p["login"], &login); err != nil {
		return account{}, err
	}
	if err := json.Unmarshal(p["email"], &email); err != nil {
		return account{}, err
	}
	return a.UserStore.Create(ctx, profile{login, email}, c)
}

func TestIdentityServiceHandler(t *testing.T) {
	f := identityUserFixture(t)
	users := jsonAccounts{f.Store}
	clock := func() time.Time { return time.Unix(20, 0) }
	opts := identity.ServiceOptions[map[string]json.RawMessage, account]{Users: users, Clock: clock, Passwords: identity.PBKDF2PasswordHasher{Iterations: 10}, FailedSignInFloor: new(time.Duration)}
	s, err := identity.NewService(opts)
	if err != nil {
		t.Fatal(err)
	}
	mux, err := identity.NewHandler(s, identity.HandlerOptions{Origin: "https://app.example", Authenticated: func(w http.ResponseWriter, _ *http.Request, id, action string) {
		w.Header().Set("User", id)
		w.Header().Set("Action", action)
		w.WriteHeader(200)
	}})
	if err != nil {
		t.Fatal(err)
	}
	post := func(path, data string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", path, strings.NewReader(data))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	w := post("/signup", `{"login":"ada","email":"ada@example.invalid","password":"my password"}`)
	id := w.Header().Get("User")
	if w.Code != 200 || id == "" {
		t.Fatal("signup", w.Code, w.Body)
	}
	w = post("/signin", `{"identifier":"ada","password":"my password"}`)
	if w.Code != 200 || w.Header().Get("User") != id || w.Header().Get("Action") != "signIn" {
		t.Fatal("signin", w.Code, w.Body)
	}
	w = post("/signin", `{"identifier":"ada","password":"wrong"}`)
	if w.Code != 401 || w.Header().Get("User") != "" {
		t.Fatal("refusal", w.Code, w.Body)
	}
}

func TestResolvedIdentityMustBeBound(t *testing.T) {
	f := identityUserFixture(t)
	clock := func() time.Time { return time.Unix(20, 0) }
	hasher := identity.PBKDF2PasswordHasher{Iterations: 10}
	opts := identity.ServiceOptions[profile, account]{Users: f.Store, Clock: clock, Passwords: hasher, FailedSignInFloor: new(time.Duration)}
	p := f.Profile(1)
	credential, err := hasher.Hash(t.Context(), "current password")
	if err != nil {
		t.Fatal(err)
	}
	existing, err := f.Store.Create(t.Context(), p.Profile, credential)
	if err != nil {
		t.Fatal(err)
	}
	opts.ResolveUnknownIdentifier = func(context.Context, string, string) (account, bool, error) { return existing, true, nil }
	s, err := identity.NewService(opts)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := s.SignIn(t.Context(), "alias", "current password"); got != "" || err != nil {
		t.Fatal("resolver identity was unbound", got, err)
	}
	p2 := f.Profile(2)
	opts.ResolveUnknownIdentifier = func(ctx context.Context, _ string, _ string) (account, bool, error) {
		u, err := f.Store.Create(ctx, p2.Profile, credential)
		return u, err == nil, err
	}
	s, err = identity.NewService(opts)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := s.SignIn(t.Context(), p2.Identifier, "wrong"); got != "" || err != nil {
		t.Fatal("resolver password was unbound", got, err)
	}
}

func TestIdentityMailFailure(t *testing.T) {
	f := identityUserFixture(t)
	clock := func() time.Time { return time.Unix(20, 0) }
	var issued string
	flow := identity.TokenFlow{Clock: clock, Store: identity.NewMemoryTokenFlowStore()}
	s, err := identity.NewService(identity.ServiceOptions[profile, account]{Users: f.Store, Clock: clock, Passwords: identity.PBKDF2PasswordHasher{Iterations: 10},
		Mail: &identity.MailOptions{Tokens: flow, Deliver: func(_ context.Context, m identity.DeliveryMessage) error {
			issued = m.Token.Expose()
			return errors.New("mail unavailable")
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	p := f.Profile(1)
	if _, err := s.SignUp(t.Context(), "valid password", p.Profile); err != nil {
		t.Fatal(err)
	}
	if err := s.RequestPasswordReset(t.Context(), "missing@example.invalid"); err != nil || issued != "" {
		t.Fatal("unknown address", err)
	}
	if err := s.RequestPasswordReset(t.Context(), p.Email); err != nil || issued == "" {
		t.Fatal("delivery revealed account", err)
	}
	if got, err := s.ResetPassword(t.Context(), issued, "valid password"); got != "" || err != nil {
		t.Fatal("undelivered reset survived", err)
	}
}

func TestIdentityMailedSignIn(t *testing.T) {
	f := identityUserFixture(t)
	ctx := t.Context()
	now := time.Unix(123, 0)
	clock := func() time.Time { return now }
	flow := identity.TokenFlow{Clock: clock, Store: identity.NewMemoryTokenFlowStore()}
	otp, err := identity.NewEmailOTP(identity.EmailOTPOptions{Store: identity.NewMemoryOTPStore(), Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	var link identity.DeliveryMessage
	var code identity.CodeDeliveryMessage
	store, err := identity.NewMemoryLockoutStore(identity.MemoryLockoutOptions{Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	lock := &identity.DefaultAccountLockout{Store: store, Clock: clock, MaxAttempts: 1}
	mail := &identity.MailOptions{BaseURL: "https://example.org/app/", Tokens: flow, Deliver: func(_ context.Context, v identity.DeliveryMessage) error { link = v; return nil },
		OTP: otp, DeliverCode: func(_ context.Context, v identity.CodeDeliveryMessage) error { code = v; return nil }}
	noWait := func(context.Context, time.Duration) error { return nil }
	s, err := identity.NewService(identity.ServiceOptions[profile, account]{Users: f.Store, Clock: clock, Passwords: identity.PBKDF2PasswordHasher{Iterations: 10}, Mail: mail, Lockout: lock, Wait: noWait})
	if err != nil {
		t.Fatal(err)
	}
	p := f.Profile(1)
	id, err := s.SignUp(ctx, "some password", p.Profile)
	if err != nil {
		t.Fatal(err)
	}
	p2 := f.Profile(2)
	id2, err := s.SignUp(ctx, "some password", p2.Profile)
	if err != nil {
		t.Fatal(err)
	}
	b := identity.NewSignInLinkBinding("")
	other := identity.NewSignInLinkBinding("")
	if got := identity.NewSignInLinkBinding(b.Nonce.Expose()); !got.Nonce.Equal(b.Nonce) || got.Binding != b.Binding || other.Nonce.Equal(b.Nonce) || identity.VerifySignInLinkBinding(other.Nonce.Expose(), b.Binding) {
		t.Fatal("binding generation")
	}
	if err := s.RequestSignInLink(ctx, p.Email, identity.SignInLinkOptions{Binding: b.Binding}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(link.URL, b.Nonce.Expose()) || !strings.Contains(link.URL, "binding="+b.Binding) || !strings.Contains(link.URL, "/signin-link?") {
		t.Fatal("emailed URL")
	}
	for _, nonce := range []string{"", other.Nonce.Expose()} {
		result, err := s.ConsumeSignInLink(ctx, link.Token.Expose(), identity.ConsumeSignInLinkOptions{Nonce: nonce})
		if err != nil || result.Status != identity.LinkOtherBrowser || result.UserID != "" {
			t.Fatal("wrong browser", result, err)
		}
	}
	f.SetEmail(id, "changed@example.invalid")
	result, err := s.ConsumeSignInLink(ctx, link.Token.Expose(), identity.ConsumeSignInLinkOptions{Nonce: b.Nonce.Expose()})
	if result.Status != identity.LinkInvalid || err != nil {
		t.Fatal("stale address", result, err)
	}
	f.SetEmail(id, p.Email)
	result, err = s.ConsumeSignInLink(ctx, link.Token.Expose(), identity.ConsumeSignInLinkOptions{Nonce: b.Nonce.Expose()})
	if err != nil || result.UserID != id || result.Email != p.Email || result.Status != identity.LinkSuccess {
		t.Fatal(result, err)
	}
	result, err = s.ConsumeSignInLink(ctx, link.Token.Expose(), identity.ConsumeSignInLinkOptions{Nonce: b.Nonce.Expose()})
	if err != nil || result.Status != identity.LinkInvalid {
		t.Fatal("replay", result, err)
	}
	if err := s.RequestSignInLink(ctx, p.Email, identity.SignInLinkOptions{Lifetime: time.Minute}); err != nil {
		t.Fatal(err)
	}
	result, err = s.ConsumeSignInLink(ctx, link.Token.Expose(), identity.ConsumeSignInLinkOptions{RequireBinding: true})
	if err != nil || result.Status != identity.LinkOtherBrowser {
		t.Fatal("binding required", result, err)
	}
	now = now.Add(time.Minute)
	result, err = s.ConsumeSignInLink(ctx, link.Token.Expose(), identity.ConsumeSignInLinkOptions{RequireBinding: true})
	if err != nil || result.Status != identity.LinkExpired {
		t.Fatal("expired at equality", result, err)
	}
	if _, err := lock.ReserveAttempt(ctx, id); err != nil {
		t.Fatal(err)
	}
	if err := s.RequestAccountUnlock(ctx, id, p.Email); err != nil {
		t.Fatal(err)
	}
	result, err = s.UnlockAccount(ctx, link.Token.Expose())
	if err != nil || result.Status != identity.LinkSuccess || result.UserID != id {
		t.Fatal("unlock", result, err)
	}
	state, err := lock.Status(ctx, id)
	if err != nil || state.Locked {
		t.Fatal("still locked", err)
	}
	if err := s.RequestSignInCode(ctx, "unknown"); err != nil || code.Code.Expose() != "" {
		t.Fatal("unknown code delivery", err)
	}
	if err := s.RequestSignInCode(ctx, p.Email); err != nil || code.Subject != id || code.Code.Expose() == "" {
		t.Fatal("sign-in code", err)
	}
	f.SetEmail(id, "changed@example.invalid")
	f.SetEmail(id2, p.Email)
	if got, err := s.VerifySignInCode(ctx, p.Email, code.Code.Expose()); err != nil || got != "" {
		t.Fatal("code transferred to different user", err)
	}
	f.SetEmail(id2, p2.Email)
	f.SetEmail(id, p.Email)
	if got, err := s.VerifySignInCode(ctx, p.Email, code.Code.Expose()); err != nil || got != id {
		t.Fatal("valid code", err)
	}
	if got, err := s.VerifySignInCode(ctx, p.Email, code.Code.Expose()); err != nil || got != "" {
		t.Fatal("code replay", err)
	}
}

func TestAccountLifecycleObserver(t *testing.T) {
	f := identityUserFixture(t)
	ctx := t.Context()
	clock := func() time.Time { return time.Unix(31, 0) }
	var events []identity.IdentityEvent
	var delivered identity.DeliveryMessage
	sendFails := true
	mail := &identity.MailOptions{Tokens: identity.TokenFlow{Clock: clock, Store: identity.NewMemoryTokenFlowStore()}, Deliver: func(_ context.Context, m identity.DeliveryMessage) error {
		delivered = m
		if sendFails {
			return errors.New("mail failed")
		}
		return nil
	}}
	cfg := identity.ServiceOptions[profile, account]{Users: f.Store, Clock: clock, Mail: mail, Passwords: identity.PBKDF2PasswordHasher{Iterations: 10}, FailedSignInFloor: new(time.Duration(0)),
		OnEvent: func(_ context.Context, e identity.IdentityEvent) {
			events = append(events, e)
			panic("observer offline")
		}}
	s, err := identity.NewService(cfg)
	if err != nil {
		t.Fatal(err)
	}
	p := f.Profile(1)
	id, err := s.SignUp(ctx, "valid password", p.Profile)
	if err != nil || id == "" {
		t.Fatal(id, err)
	}
	last := func(kind string) identity.IdentityEvent {
		t.Helper()
		if len(events) == 0 || events[len(events)-1].Kind != kind {
			t.Fatalf("wanted %s got %+v", kind, events)
		}
		return events[len(events)-1]
	}
	if last("sign_up").UserID != id {
		t.Fatal(events)
	}
	if got, err := s.SignIn(ctx, p.Identifier, "incorrect"); got != "" || err != nil || last("sign_in.failed").Reason != identity.WrongPassword {
		t.Fatal(got, err)
	}
	if got, err := s.SignIn(ctx, "other@example.org", "incorrect"); got != "" || err != nil || last("sign_in.failed").Reason != identity.UnknownIdentifier {
		t.Fatal(got, err)
	}
	if got, err := s.SignIn(ctx, p.Identifier, "valid password"); got != id || err != nil || last("sign_in.succeeded").UserID != id {
		t.Fatal(got, err)
	}
	if err := s.RequestPasswordReset(ctx, p.Email); err != nil || last("password_reset.requested").UserID != id {
		t.Fatal(err, events)
	}
	if failed := events[len(events)-2]; failed.Kind != "delivery.failed" || !failed.Invalidated || failed.Hook != "sendPasswordReset" || failed.Error == "" {
		t.Fatal("delivery failure is reported before the request", events)
	}
	if got, err := s.ResetPassword(ctx, delivered.Token.Expose(), "valid password"); err != nil || got != "" || last("password_reset.failed").Reason != "invalid_token" {
		t.Fatal(err, events)
	}
	sendFails = false
	if err := s.RequestEmailVerification(ctx, id, p.Email); err != nil {
		t.Fatal(err)
	}
	v, err := s.VerifyEmail(ctx, delivered.Token.Expose(), id)
	if err != nil || v.Status != identity.VerifyEmailSuccess || v.UserID != id || v.Email != p.Email || last("email_verification.completed").Email != p.Email {
		t.Fatal(v, err)
	}
	if v, err := s.VerifyEmail(ctx, delivered.Token.Expose(), id); err != nil || v.Status != identity.VerifyEmailInvalid || last("email_verification.failed").Reason != "invalid" {
		t.Fatal(v, err, events)
	}
}

func TestIdentityObservedLimits(t *testing.T) {
	f := identityUserFixture(t)
	clock := func() time.Time { return time.Unix(100, 0) }
	limiter := &identity.DefaultRateLimiter{Store: identity.NewMemoryRateLimitStore(), Clock: clock, Limit: 1}
	locks, err := identity.NewMemoryLockoutStore(identity.MemoryLockoutOptions{Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	var events []identity.IdentityEvent
	cfg := identity.ServiceOptions[profile, account]{Users: f.Store, Clock: clock, Passwords: identity.PBKDF2PasswordHasher{Iterations: 10}, FailedSignInFloor: new(time.Duration(0)), RateLimiter: limiter, LogOnly: true, Lockout: identity.DefaultAccountLockout{Store: locks, Clock: clock, MaxAttempts: 1}, OnEvent: func(_ context.Context, e identity.IdentityEvent) { events = append(events, e) }}
	service, err := identity.NewService(cfg)
	if err != nil {
		t.Fatal(err)
	}
	p := f.Profile(1)
	id, err := service.SignUp(t.Context(), "valid password", p.Profile)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if got, err := service.SignIn(t.Context(), p.Identifier, "wrong"); err != nil || got != "" {
			t.Fatal("bad password authenticated", got, err)
		}
	}
	got, err := service.SignIn(t.Context(), p.Identifier, "valid password")
	if err != nil || got != id {
		t.Fatal("observation blocked valid credential", err)
	}
	seen := map[string]bool{}
	for _, e := range events {
		if e.Enforced {
			t.Fatal("marked observed protection as enforced", e.Kind)
		}
		seen[e.Kind] = true
	}
	for _, kind := range []string{"lockout", "sign_in.locked", "sign_in.rate_limited", "sign_in.succeeded"} {
		if !seen[kind] {
			t.Fatal("missing audit event", kind)
		}
	}
	limiter.Store = downRateStore{}
	if got, err = service.SignIn(t.Context(), p.Identifier, "valid password"); err != nil || got != id {
		t.Fatal("log-only refused on a rate store failure", got, err)
	}
	limiter.Store = nil
	if got, err = service.SignIn(t.Context(), p.Identifier, "valid password"); err == nil || got != "" {
		t.Fatal("misconfigured limiter admitted", got, err)
	}
}

type downRateStore struct{}

func (downRateStore) Increment(context.Context, string, time.Duration, time.Time) (identity.RateBucket, error) {
	return identity.RateBucket{}, errors.New("rate store down")
}
func (downRateStore) Reset(context.Context, string) error { return nil }

func mailedService(t *testing.T, wait func(context.Context, time.Duration) error) (*identity.Service[profile, account], string, *identity.CodeDeliveryMessage) {
	t.Helper()
	f := identityUserFixture(t)
	clock := func() time.Time { return time.Unix(123, 0) }
	otp, err := identity.NewEmailOTP(identity.EmailOTPOptions{Store: identity.NewMemoryOTPStore(), Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	code := new(identity.CodeDeliveryMessage)
	mail := &identity.MailOptions{BaseURL: "https://example.org/app/", Tokens: identity.TokenFlow{Clock: clock, Store: identity.NewMemoryTokenFlowStore()},
		Deliver: func(context.Context, identity.DeliveryMessage) error { return nil },
		OTP:     otp, DeliverCode: func(_ context.Context, v identity.CodeDeliveryMessage) error { *code = v; return nil }}
	s, err := identity.NewService(identity.ServiceOptions[profile, account]{Users: f.Store, Clock: clock, Passwords: identity.PBKDF2PasswordHasher{Iterations: 10}, Mail: mail, Wait: wait, FailedSignInFloor: &testFloor})
	if err != nil {
		t.Fatal(err)
	}
	p := f.Profile(1)
	if _, err := s.SignUp(t.Context(), "some password", p.Profile); err != nil {
		t.Fatal(err)
	}
	return s, p.Email, code
}

func TestSignInCodeChecksAreLimitedPerEmailWithoutAConfiguredLimiter(t *testing.T) {
	s, email, _ := mailedService(t, func(context.Context, time.Duration) error { return nil })
	ctx := t.Context()
	for i := range 10 {
		var err error
		if i == 0 || i == 5 {
			err = s.RequestSignInCode(ctx, email)
		} else {
			_, err = s.VerifySignInCode(ctx, email, "000000")
		}
		if err != nil {
			t.Fatal(i, err)
		}
	}
	_, err := s.VerifySignInCode(ctx, email, "000000")
	var limited *identity.AccountError
	if !errors.As(err, &limited) || limited.Code != "rate_limited" {
		t.Fatal("eleventh check admitted", err)
	}
}

func TestEmailRequestsForUnknownAndKnownAddressesAreHeldToTheFloor(t *testing.T) {
	var waits []time.Duration
	s, known, _ := mailedService(t, func(_ context.Context, d time.Duration) error { waits = append(waits, d); return nil })
	ctx := t.Context()
	for _, email := range []string{"nobody@example.invalid", known} {
		waits = nil
		if err := s.RequestPasswordReset(ctx, email); err != nil {
			t.Fatal(err)
		}
		if err := s.RequestSignInLink(ctx, email, identity.SignInLinkOptions{}); err != nil {
			t.Fatal(err)
		}
		if err := s.RequestSignInCode(ctx, email); err != nil {
			t.Fatal(err)
		}
		if len(waits) != 3 || !heldToFloor(waits[0]) || !heldToFloor(waits[1]) || !heldToFloor(waits[2]) {
			t.Fatal(email, waits)
		}
	}
}

func TestMailFlowsAreLimitedPerAddressByDefault(t *testing.T) {
	for _, flow := range []struct {
		name    string
		request func(context.Context, *identity.Service[profile, account], string, string) error
	}{
		{"password reset", func(ctx context.Context, s *identity.Service[profile, account], _, email string) error {
			return s.RequestPasswordReset(ctx, email)
		}},
		{"sign-in link", func(ctx context.Context, s *identity.Service[profile, account], _, email string) error {
			return s.RequestSignInLink(ctx, email, identity.SignInLinkOptions{})
		}},
		{"sign-in code", func(ctx context.Context, s *identity.Service[profile, account], _, email string) error {
			return s.RequestSignInCode(ctx, email)
		}},
		{"email verification", func(ctx context.Context, s *identity.Service[profile, account], id, email string) error {
			return s.RequestEmailVerification(ctx, id, email)
		}},
		{"account unlock", func(ctx context.Context, s *identity.Service[profile, account], id, email string) error {
			return s.RequestAccountUnlock(ctx, id, email)
		}},
	} {
		t.Run(flow.name, func(t *testing.T) {
			f := identityUserFixture(t)
			now := func() time.Time { return time.Unix(100, 0) }
			otp, err := identity.NewEmailOTP(identity.EmailOTPOptions{Store: identity.NewMemoryOTPStore(), Clock: now})
			if err != nil {
				t.Fatal(err)
			}
			s, err := identity.NewService(identity.ServiceOptions[profile, account]{
				Users: f.Store, Clock: now, Passwords: identity.PBKDF2PasswordHasher{Iterations: 10},
				Wait: func(context.Context, time.Duration) error { return nil },
				Mail: &identity.MailOptions{
					Tokens:  identity.TokenFlow{Clock: now, Store: identity.NewMemoryTokenFlowStore()},
					Deliver: func(context.Context, identity.DeliveryMessage) error { return nil },
					OTP:     otp, DeliverCode: func(context.Context, identity.CodeDeliveryMessage) error { return nil },
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			p := f.Profile(1)
			id, err := s.SignUp(t.Context(), "🙂🙂🙂🙂", p.Profile)
			if err != nil {
				t.Fatal(err)
			}
			for i := range 11 {
				// Every other request folds the address's case, which counts the same.
				email := p.Identifier
				if i%2 == 1 {
					email = strings.ToUpper(email)
				}
				err := flow.request(t.Context(), s, string(id), email)
				if i < 10 && err != nil {
					t.Fatal("request", i+1, err)
				}
				if i == 10 {
					refused, ok := err.(*identity.AccountError)
					if !ok || refused.Code != "rate_limited" {
						t.Fatalf("request 11: got %v, want rate_limited", err)
					}
				}
			}
			if err := flow.request(t.Context(), s, "another-user", "other@example.com"); err != nil {
				t.Fatal("another address shares the bound", err)
			}
		})
	}
}

// testFloor is long enough that a slow runner's own work cannot take a
// held wait out of heldToFloor's range: the floor is real elapsed time.
var testFloor = 5 * time.Second

// heldToFloor reports a wait testFloor asked for, less the call's own work.
func heldToFloor(d time.Duration) bool {
	return d > testFloor-time.Second && d <= testFloor
}

func TestVerifyEmailAnswersAnExpiredLinkAsAStatusWithItsEvent(t *testing.T) {
	f := identityUserFixture(t)
	ctx := t.Context()
	now := time.Unix(100, 0)
	clock := func() time.Time { return now }
	var message identity.DeliveryMessage
	var events []identity.IdentityEvent
	s, err := identity.NewService(identity.ServiceOptions[profile, account]{
		Users: f.Store, Passwords: identity.PBKDF2PasswordHasher{Iterations: 10}, Clock: clock,
		OnEvent: func(_ context.Context, e identity.IdentityEvent) { events = append(events, e) },
		Mail: &identity.MailOptions{
			Tokens:  identity.TokenFlow{Clock: clock, Store: identity.NewMemoryTokenFlowStore()},
			Deliver: func(_ context.Context, m identity.DeliveryMessage) error { message = m; return nil },
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	p := f.Profile(1)
	id, err := s.SignUp(ctx, "valid password", p.Profile)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.RequestEmailVerification(ctx, id, p.Email); err != nil {
		t.Fatal(err)
	}
	now = now.Add(25 * time.Hour)
	got, err := s.VerifyEmail(ctx, message.Token.Expose(), id)
	if err != nil || got != (identity.VerifyEmailResult{Status: identity.VerifyEmailExpired}) || f.EmailVerified(id) {
		t.Fatal(got, err)
	}
	if last := events[len(events)-1]; last.Kind != "email_verification.failed" || last.Reason != "expired" {
		t.Fatal(last)
	}
}
