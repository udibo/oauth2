// Package identityharness serves the shared identity control protocol
// (conformance/HARNESS.md, "Identity harness") over the identity package.
//
// The adapter only renames and serialises: every op calls the public export
// conformance/identity-ops.yaml names, with no defaults, retries or error
// conversion beyond answering a non-identity error as "unexpected".
package identityharness

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"math"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/udibo/oauth2/go/identity"
	"github.com/udibo/oauth2/go/identity/external"
	"github.com/udibo/oauth2/go/identity/passkey"
)

const startMS = 1_000_000_000_000

type call struct {
	Op   string          `json:"op"`
	Args json.RawMessage `json:"args"`
}

type step struct {
	Call  string          `json:"call"`
	Args  json.RawMessage `json:"args"`
	Clock *clockBody      `json:"clock"`
}

type clockBody struct {
	SetMS     *int64 `json:"set_ms"`
	AdvanceMS *int64 `json:"advance_ms"`
}

type fault struct {
	Plain    bool   `json:"plain"`
	Error    string `json:"error"`
	Refuse   bool   `json:"refuse"`
	After    int    `json:"after"`
	Times    *int   `json:"times"`
	Before   []step `json:"before"`
	Optional bool   `json:"optional"`
}

// faultPoints are the store methods the harness wraps
// (conformance/identity-ops.yaml, fault_points).
var faultPoints = []string{
	"users.create", "users.find_by_identifier", "users.find_by_email", "users.email_of",
	"users.get_credential", "users.set_credential", "users.replace_credential",
	"users.reset_credential", "users.mark_email_verified", "users.get_legacy_credential",
	"users.clear_legacy_credential",
	"lockout_store.get", "lockout_store.increment", "lockout_store.lock",
	"lockout_store.release", "lockout_store.clear",
	"rate_store.increment", "rate_store.reset",
	"token_store.save", "token_store.get", "token_store.mark_consumed",
	"token_store.delete_by_subject", "token_store.replace_pending",
	"otp_store.create", "otp_store.find_active", "otp_store.record_attempt",
	"otp_store.consume", "otp_store.invalidate_by_id", "otp_store.invalidate",
	"delivery.send",
	"mfa_store.confirm", "mfa_store.rotate_recovery", "mfa_store.advance",
	"mfa_store.spend_recovery", "mfa_store.disable", "mfa_store.get",
	"passkey_store.list", "passkey_store.find", "passkey_store.add",
	"passkey_store.record_use", "passkey_store.rename", "passkey_store.remove",
	"challenge_store.put", "challenge_store.take",
}

// errorCodes are the identity error codes an error fault may name
// (conformance/identity-ops.yaml, error_codes).
var errorCodes = []string{
	"invalid_credentials", "invalid_token", "rate_limited", "weak_password",
	"identifier_taken", "email_not_verified", "mfa_not_enrolled",
	"mfa_already_enrolled", "passkey_limit_reached", "passkey_not_registered",
	"captcha_failed", "forbidden_origin",
}

// checkFaults refuses a fault at a point the harness does not wrap, a before
// call to an op it does not serve and a before clock step it cannot apply,
// so no armed fault can be a silent no-op.
func checkFaults(f map[string]*fault) error {
	for point, fl := range f {
		if !slices.Contains(faultPoints, point) {
			return errors.New("the harness does not wrap fault point " + point)
		}
		if fl == nil {
			return errors.New("fault " + point + " is null")
		}
		if fl.Error != "" && !slices.Contains(errorCodes, fl.Error) {
			return errors.New("fault " + point + ": " + fl.Error + " is not an identity error code")
		}
		for _, s := range fl.Before {
			switch {
			case s.Clock != nil && s.Call == "":
				c := *s.Clock
				if (c.SetMS == nil) == (c.AdvanceMS == nil) || (c.AdvanceMS != nil && *c.AdvanceMS <= 0) {
					return errors.New("fault " + point + ": a before clock step needs exactly one of set_ms or a positive advance_ms")
				}
			case s.Clock == nil && s.Call != "":
				if _, ok := ops[s.Call]; !ok {
					return errors.New("fault " + point + ": the harness does not serve before op " + s.Call)
				}
				if err := argProblem(s.Call, s.Args); err != nil {
					return errors.New("fault " + point + ": " + err.Error())
				}
			default:
				return errors.New("fault " + point + ": a before step is exactly one of call or clock")
			}
		}
	}
	return nil
}

type limit struct {
	Limit    int          `json:"limit"`
	WindowMS *msOrUnbound `json:"window_ms"`
}

// msOrUnbound is a millisecond count or "unbounded", the largest value the
// language allows.
type msOrUnbound struct {
	ms        int64
	unbounded bool
}

func (m *msOrUnbound) UnmarshalJSON(b []byte) error {
	if string(b) == `"unbounded"` {
		m.unbounded = true
		return nil
	}
	return json.Unmarshal(b, &m.ms)
}

func (m *msOrUnbound) duration() time.Duration {
	if m == nil {
		return 0
	}
	if m.unbounded {
		return time.Duration(math.MaxInt64)
	}
	return time.Duration(m.ms) * time.Millisecond
}

func (m *msOrUnbound) count() int {
	if m == nil {
		return 0
	}
	if m.unbounded {
		return math.MaxInt
	}
	return int(m.ms)
}

// mailConfig is the `mail` setting; Codes adds sign-in codes over the
// fault-wrapped OTP store.
type mailConfig struct {
	Codes *struct {
		Digits      *int   `json:"digits"`
		TTLMS       *int64 `json:"ttl_ms"`
		MaxAttempts *int   `json:"max_attempts"`
	} `json:"codes"`
}

type config struct {
	Password *struct {
		Iterations int `json:"iterations"`
	} `json:"password"`
	Lockout *struct {
		MaxAttempts    int          `json:"max_attempts"`
		LockDurationMS *msOrUnbound `json:"lock_duration_ms"`
		Store          *struct {
			TTLMS      *msOrUnbound `json:"ttl_ms"`
			MaxEntries *msOrUnbound `json:"max_entries"`
		} `json:"store"`
	} `json:"lockout"`
	RateLimit  *limit `json:"rate_limit"`
	RateLimits *struct {
		Default *limit `json:"default"`
		SignIn  *limit `json:"sign_in"`
	} `json:"rate_limits"`
	LogOnly             bool            `json:"log_only"`
	FailedSignInFloorMS *int64          `json:"failed_sign_in_floor_ms"`
	Resolver            *resolverConfig `json:"resolver"`
	Legacy              *struct {
		ID string `json:"id"`
	} `json:"legacy"`
	MFA      *mfaConfig        `json:"mfa"`
	Mail     *mailConfig       `json:"mail"`
	External *externalConfig   `json:"external"`
	Passkeys *passkeysConfig   `json:"passkeys"`
	Faults   map[string]*fault `json:"faults"`
}

type resolverConfig struct {
	Returns  string  `json:"returns"`
	Password *string `json:"password"`
	Login    *string `json:"login"`
}

// resolver answers what the scenario picked for the identity service's
// unknown-identifier resolver.
func (c *resolverConfig) resolver(st *state, hasher identity.PBKDF2PasswordHasher) (func(context.Context, string, string) (user, bool, error), error) {
	switch c.Returns {
	case "create", "none", "fail", "not_checked", "existing":
	default:
		return nil, errors.New("resolver.returns must be one of create, none, fail, not_checked, existing")
	}
	if (c.Returns == "create") != (c.Password != nil) {
		return nil, errors.New("resolver.password goes with returns: create, and only with it")
	}
	if (c.Returns == "existing") != (c.Login != nil) {
		return nil, errors.New("resolver.login goes with returns: existing, and only with it")
	}
	return func(ctx context.Context, identifier, password string) (user, bool, error) {
		switch c.Returns {
		case "create":
			if password != *c.Password {
				return user{}, false, nil
			}
			credential, err := hasher.Hash(ctx, password)
			if err != nil {
				return user{}, false, err
			}
			email := ""
			if strings.Contains(identifier, "@") {
				email = identifier
			}
			created, err := st.users.Create(ctx, profile{Login: identifier, Email: email}, credential)
			return created, err == nil, err
		case "fail":
			return user{}, false, errors.New("the resolver failed")
		case "not_checked":
			return user{}, false, identity.ErrPasswordNotChecked
		case "existing":
			found, ok := st.users.byLogin(*c.Login)
			return found, ok, nil
		}
		return user{}, false, nil
	}, nil
}

type mfaConfig struct {
	RecoveryCodeCount int `json:"recovery_code_count"`
	TOTP              *struct {
		Algorithm string `json:"algorithm"`
		Digits    int    `json:"digits"`
		PeriodMS  int64  `json:"period_ms"`
	} `json:"totp"`
	RateLimit *limit `json:"rate_limit"`
	LogOnly   bool   `json:"log_only"`
}

// state is one configured harness: services over fault-injecting stores.
type state struct {
	h           *Handler
	service     *identity.Service[profile, user]
	users       *users
	lockout     identity.DefaultAccountLockout
	locks       *identity.MemoryLockoutStore
	limiter     identity.DefaultRateLimiter
	rates       *identity.MemoryRateLimitStore
	mfa         *identity.MFAService
	mfaStore    *identity.MemoryMFAStore
	tokens      *identity.MemoryTokenFlowStore
	external    *externalState
	passkeys    *passkey.Service
	passkeyRPID string
}

// Handler is the identity harness. Construct it with New.
type Handler struct {
	mu      sync.Mutex
	clockMS int64
	st      *state

	faultMu sync.Mutex
	faults  map[string]*fault
	hits    map[string]int
	fired   map[string]int
	running map[string]bool

	sinkMu sync.Mutex
	sink   *[]map[string]any
	outbox *[]map[string]any
	waited time.Duration

	// broken is set when a call cannot be answered as the library's outcome.
	brokenMu     sync.Mutex
	brokenStatus int
	broken       string

	// unmapped lists requests the external transport refused because no fake
	// upstream stands in for their host; the runner fails the scenario.
	unmappedMu sync.Mutex
	unmapped   []string
}

func (h *Handler) fail(status int, msg string) {
	h.brokenMu.Lock()
	defer h.brokenMu.Unlock()
	if h.broken == "" {
		h.brokenStatus, h.broken = status, msg
	}
}

// New returns an unseeded harness.
func New() *Handler {
	return &Handler{clockMS: startMS}
}

func (h *Handler) now() time.Time {
	h.mu.Lock()
	defer h.mu.Unlock()
	return time.UnixMilli(h.clockMS)
}

func (h *Handler) nowMS() int64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.clockMS
}

func (h *Handler) moveClock(c clockBody) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	switch {
	case c.SetMS != nil && c.AdvanceMS == nil:
		h.clockMS = *c.SetMS
	case c.AdvanceMS != nil && c.SetMS == nil && *c.AdvanceMS > 0:
		h.clockMS += *c.AdvanceMS
	default:
		return errors.New("clock needs exactly one of set_ms or a positive advance_ms")
	}
	return nil
}

func decode(r io.Reader, dest any) error {
	d := json.NewDecoder(io.LimitReader(r, 64<<20))
	d.DisallowUnknownFields()
	if err := d.Decode(dest); err != nil {
		return err
	}
	if d.Decode(new(any)) != io.EOF {
		return errors.New("trailing data in control body")
	}
	return nil
}

func write(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if v != nil {
		_ = json.NewEncoder(w).Encode(v)
	}
}

func refuse(w http.ResponseWriter, err error) {
	write(w, 400, map[string]string{"error": "invalid_request", "error_description": err.Error()})
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet && r.URL.Path == "/__conformance/info" {
		names := make([]string, 0, len(ops))
		for name := range ops {
			names = append(names, name)
		}
		write(w, 200, map[string]any{"language": "go", "role": "identity", "ops": names, "op_args": opArgs, "fault_points": faultPoints, "error_codes": errorCodes})
		return
	}
	if r.Method == http.MethodGet && r.URL.Path == "/__conformance/identity/faults" {
		h.faultMu.Lock()
		fired := maps.Clone(h.fired)
		h.faultMu.Unlock()
		write(w, 200, map[string]any{"fired": fired})
		return
	}
	if r.Method != http.MethodPost || !strings.HasPrefix(r.URL.Path, "/__conformance/") {
		write(w, 404, map[string]string{"error": "not_found"})
		return
	}
	switch r.URL.Path {
	case "/__conformance/identity/reset":
		h.mu.Lock()
		h.st, h.clockMS = nil, startMS
		h.mu.Unlock()
		h.setFaults(nil)
		write(w, 204, nil)
	case "/__conformance/clock":
		var c clockBody
		if err := decode(r.Body, &c); err != nil {
			refuse(w, err)
			return
		}
		if err := h.moveClock(c); err != nil {
			refuse(w, err)
			return
		}
		write(w, 200, map[string]int64{"now_ms": h.nowMS()})
	case "/__conformance/identity/configure":
		var c config
		if err := decode(r.Body, &c); err != nil {
			refuse(w, err)
			return
		}
		if err := checkFaults(c.Faults); err != nil {
			refuse(w, err)
			return
		}
		st, err := h.build(c)
		if err != nil {
			refuse(w, err)
			return
		}
		h.mu.Lock()
		h.st = st
		h.mu.Unlock()
		h.setFaults(c.Faults)
		write(w, 204, nil)
	case "/__conformance/identity/faults":
		var f map[string]*fault
		if err := decode(r.Body, &f); err != nil {
			refuse(w, err)
			return
		}
		if err := checkFaults(f); err != nil {
			refuse(w, err)
			return
		}
		h.setFaults(f)
		write(w, 204, nil)
	case "/__conformance/identity/call":
		var c call
		if err := decode(r.Body, &c); err != nil {
			refuse(w, err)
			return
		}
		h.serveCalls(w, []call{c}, false, true)
	case "/__conformance/identity/batch", "/__conformance/identity/parallel":
		var body struct {
			Calls []call `json:"calls"`
		}
		if err := decode(r.Body, &body); err != nil {
			refuse(w, err)
			return
		}
		h.serveCalls(w, body.Calls, r.URL.Path == "/__conformance/identity/parallel", false)
	default:
		write(w, 404, map[string]string{"error": "not_found"})
	}
}

func (h *Handler) serveCalls(w http.ResponseWriter, calls []call, parallel, single bool) {
	h.mu.Lock()
	st := h.st
	h.mu.Unlock()
	if st == nil {
		write(w, 503, map[string]string{"error": "not_seeded"})
		return
	}
	for _, c := range calls {
		if _, ok := ops[c.Op]; !ok {
			write(w, 404, map[string]string{"error": "unknown_op", "op": c.Op})
			return
		}
	}
	for _, c := range calls {
		if err := argProblem(c.Op, c.Args); err != nil {
			refuse(w, err)
			return
		}
	}
	h.brokenMu.Lock()
	h.broken = ""
	h.brokenMu.Unlock()
	answers := make([]map[string]any, len(calls))
	if parallel {
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i, c := range calls {
			wg.Go(func() {
				<-start
				answers[i] = st.invoke(context.Background(), c, false)
			})
		}
		close(start)
		wg.Wait()
	} else {
		for i, c := range calls {
			answers[i] = st.invoke(context.Background(), c, true)
		}
	}
	h.brokenMu.Lock()
	status, broken := h.brokenStatus, h.broken
	h.brokenMu.Unlock()
	if broken != "" {
		code := "harness_failure"
		if status == http.StatusBadRequest {
			code = "invalid_request"
		}
		write(w, status, map[string]string{"error": code, "error_description": broken})
		return
	}
	if single {
		write(w, 200, answers[0])
		return
	}
	write(w, 200, map[string]any{"answers": answers})
}

// invoke runs one op and answers it with the events and floor wait it caused.
func (st *state) invoke(ctx context.Context, c call, record bool) map[string]any {
	h := st.h
	events := []map[string]any{}
	outbox := []map[string]any{}
	var before []map[string]any
	if record {
		h.sinkMu.Lock()
		prev, prevOutbox, prevWait := h.sink, h.outbox, h.waited
		h.sink, h.outbox, h.waited = &events, &outbox, 0
		h.sinkMu.Unlock()
		defer func() {
			h.sinkMu.Lock()
			h.sink, h.outbox, h.waited = prev, prevOutbox, prevWait
			h.sinkMu.Unlock()
		}()
		ctx = context.WithValue(ctx, beforeKey{}, &before)
	}
	result, err := ops[c.Op](ctx, st, c.Args)
	answer := map[string]any{}
	var bad *badArgs
	if errors.As(err, &bad) {
		h.fail(http.StatusBadRequest, bad.msg)
	}
	if err != nil {
		answer["error"] = errorAnswer(err)
	} else {
		answer["ok"] = result
	}
	if record {
		h.sinkMu.Lock()
		answer["events"] = events
		answer["outbox"] = outbox
		answer["waited_ms"] = h.waited.Milliseconds()
		h.sinkMu.Unlock()
		if before != nil {
			answer["before_answers"] = before
		}
	}
	if unmapped := h.takeUnmapped(); len(unmapped) > 0 {
		answer["unmapped"] = unmapped
	}
	answer["now_ms"] = h.nowMS()
	return answer
}

type beforeKey struct{}

// errorAnswer serialises an outermost identity error with the library's own
// status; anything else is "unexpected".
func errorAnswer(err error) map[string]any {
	if e, ok := err.(*external.Error); ok {
		return map[string]any{"code": string(e.Code), "message": e.Message}
	}
	e, ok := err.(*identity.AccountError)
	if !ok {
		return map[string]any{"code": "unexpected"}
	}
	out := map[string]any{"code": e.Code, "status": e.HTTPStatus()}
	if e.RetryAfter != 0 {
		out["retry_after_ms"] = e.RetryAfter.Milliseconds()
	}
	return out
}

func (h *Handler) emit(e map[string]any) {
	h.sinkMu.Lock()
	defer h.sinkMu.Unlock()
	if h.sink != nil {
		*h.sink = append(*h.sink, e)
	}
}

// deliver writes what a delivery hook received to the outbox.
func (h *Handler) deliver(entry map[string]any) {
	h.sinkMu.Lock()
	defer h.sinkMu.Unlock()
	if h.outbox != nil {
		*h.outbox = append(*h.outbox, entry)
	}
}

// outboxKinds names the outbox kind of each token purpose.
var outboxKinds = map[string]string{
	identity.PurposePasswordReset:     "password_reset",
	identity.PurposeEmailVerification: "email_verification",
	identity.PurposeAccountUnlock:     "account_unlock",
	identity.PurposeSignIn:            "sign_in_link",
}

func (h *Handler) setFaults(f map[string]*fault) {
	h.faultMu.Lock()
	defer h.faultMu.Unlock()
	h.faults, h.hits, h.fired, h.running = f, map[string]int{}, map[string]int{}, map[string]bool{}
}

// hit applies the fault armed at point, if any. A fault is disarmed while its
// own before calls run, and after and times count only outer hits.
func (st *state) hit(ctx context.Context, point string) (refused bool, err error) {
	h := st.h
	h.faultMu.Lock()
	f := h.faults[point]
	if f == nil || h.running[point] {
		h.faultMu.Unlock()
		return false, nil
	}
	n := h.hits[point]
	h.hits[point] = n + 1
	active := n >= f.After && (f.Times == nil || n < f.After+*f.Times)
	if active {
		h.fired[point]++
	}
	if active && len(f.Before) > 0 {
		h.running[point] = true
	}
	h.faultMu.Unlock()
	if !active {
		return false, nil
	}
	if len(f.Before) > 0 {
		answers, _ := ctx.Value(beforeKey{}).(*[]map[string]any)
		for _, s := range f.Before {
			if s.Clock != nil {
				if err := h.moveClock(*s.Clock); err != nil {
					h.fail(http.StatusInternalServerError, "before clock step at "+point+": "+err.Error())
				}
				continue
			}
			a := st.invoke(context.Background(), call{Op: s.Call, Args: s.Args}, true)
			a["op"] = s.Call
			if answers != nil {
				*answers = append(*answers, a)
			}
		}
		h.faultMu.Lock()
		h.running[point] = false
		h.faultMu.Unlock()
	}
	switch {
	case f.Plain:
		return false, errors.New("harness fault at " + point)
	case f.Error != "":
		return false, &identity.AccountError{Code: f.Error}
	}
	return f.Refuse, nil
}

func (h *Handler) build(c config) (*state, error) {
	st := &state{h: h, users: newUsers()}
	st.users.hit = st.hit
	lockOpts := identity.MemoryLockoutOptions{Clock: h.now}
	lockout := identity.DefaultAccountLockout{Clock: h.now}
	if l := c.Lockout; l != nil {
		lockout.MaxAttempts = l.MaxAttempts
		lockout.Duration = l.LockDurationMS.duration()
		if l.Store != nil {
			lockOpts.TTL = l.Store.TTLMS.duration()
			lockOpts.MaxEntries = l.Store.MaxEntries.count()
		}
	}
	locks, err := identity.NewMemoryLockoutStore(lockOpts)
	if err != nil {
		return nil, err
	}
	st.locks = locks
	lockout.Store = &lockStore{MemoryLockoutStore: locks, st: st}
	st.lockout = lockout

	st.rates = identity.NewMemoryRateLimitStore()
	rateStore := &rateStore{MemoryRateLimitStore: st.rates, st: st}
	limiter := func(l *limit) *identity.DefaultRateLimiter {
		if l == nil {
			return nil
		}
		return &identity.DefaultRateLimiter{Store: rateStore, Clock: h.now, Limit: l.Limit, Window: l.WindowMS.duration()}
	}
	if c.RateLimit != nil {
		st.limiter = *limiter(c.RateLimit)
	} else {
		st.limiter = identity.DefaultRateLimiter{Store: rateStore, Clock: h.now}
	}

	opts := identity.ServiceOptions[profile, user]{
		Users:   st.users,
		Clock:   h.now,
		LogOnly: c.LogOnly,
		OnEvent: func(_ context.Context, e identity.IdentityEvent) { h.emit(identityEvent(e)) },
		Wait: func(ctx context.Context, d time.Duration) error {
			h.sinkMu.Lock()
			h.waited += d
			h.sinkMu.Unlock()
			return ctx.Err()
		},
	}
	if c.Legacy != nil {
		opts.Imported = st.users
		opts.LegacyVerifiers = []identity.LegacyPasswordVerifier{identity.PBKDF2Verifier{Name: c.Legacy.ID}}
	}
	hasher := identity.PBKDF2PasswordHasher{}
	if c.Password != nil {
		hasher.Iterations = c.Password.Iterations
		opts.Passwords = hasher
	}
	if c.Resolver != nil {
		if opts.ResolveUnknownIdentifier, err = c.Resolver.resolver(st, hasher); err != nil {
			return nil, err
		}
	}
	if c.Lockout != nil {
		opts.Lockout = lockout
	}
	if c.RateLimits != nil {
		opts.RateLimiter = limiter(c.RateLimits.Default)
		opts.SignInLimiter = limiter(c.RateLimits.SignIn)
	}
	if c.FailedSignInFloorMS != nil {
		floor := time.Duration(*c.FailedSignInFloorMS) * time.Millisecond
		opts.FailedSignInFloor = &floor
	}
	if c.Mail != nil {
		st.tokens = identity.NewMemoryTokenFlowStore()
		opts.Mail = &identity.MailOptions{
			Tokens: identity.TokenFlow{Store: &tokenStore{MemoryTokenFlowStore: st.tokens, st: st}, Clock: h.now},
			Deliver: func(ctx context.Context, m identity.DeliveryMessage) error {
				if _, err := st.hit(ctx, "delivery.send"); err != nil {
					return err
				}
				entry := map[string]any{"kind": outboxKinds[m.Purpose], "to": m.To, "user_id": m.Subject, "token": m.Token.Expose(), "expires_at_ms": m.ExpiresAt.UnixMilli()}
				if m.Purpose == identity.PurposeSignIn {
					entry["binding"] = nil
					if m.Binding != "" {
						entry["binding"] = m.Binding
					}
				}
				h.deliver(entry)
				return nil
			},
		}
		if c := c.Mail.Codes; c != nil {
			otp := identity.EmailOTPOptions{Store: &otpStore{MemoryOTPStore: identity.NewMemoryOTPStore(), st: st}, Clock: h.now}
			if c.Digits != nil {
				otp.Digits = *c.Digits
			}
			if c.MaxAttempts != nil {
				otp.MaxAttempts = *c.MaxAttempts
			}
			if c.TTLMS != nil {
				otp.Lifetime = time.Duration(*c.TTLMS) * time.Millisecond
			}
			if opts.Mail.OTP, err = identity.NewEmailOTP(otp); err != nil {
				return nil, err
			}
			opts.Mail.DeliverCode = func(ctx context.Context, m identity.CodeDeliveryMessage) error {
				if _, err := st.hit(ctx, "delivery.send"); err != nil {
					return err
				}
				h.deliver(map[string]any{"kind": "sign_in_code", "to": m.To, "user_id": m.Subject, "code": m.Code.Expose(), "expires_at_ms": m.ExpiresAt.UnixMilli()})
				return nil
			}
		}
	}
	if st.service, err = identity.NewService(opts); err != nil {
		return nil, err
	}

	st.mfaStore = identity.NewMemoryMFAStore()
	mfaOpts := identity.MFAOptions{
		Store:   &mfaStore{MemoryMFAStore: st.mfaStore, st: st},
		Clock:   h.now,
		OnEvent: func(_ context.Context, e identity.MFAEvent) { h.emit(mfaEvent(e)) },
	}
	if m := c.MFA; m != nil {
		mfaOpts.RecoveryCodeCount = m.RecoveryCodeCount
		mfaOpts.LogOnly = m.LogOnly
		if m.TOTP != nil {
			mfaOpts.TOTP = identity.TOTP{Algorithm: m.TOTP.Algorithm, Digits: m.TOTP.Digits, Period: time.Duration(m.TOTP.PeriodMS) * time.Millisecond}
		}
		if l := limiter(m.RateLimit); l != nil {
			mfaOpts.Limiter = l
		}
	}
	if st.mfa, err = identity.NewMFAService(mfaOpts); err != nil {
		return nil, err
	}
	if c.External != nil {
		if st.external, err = h.buildExternal(c.External); err != nil {
			return nil, err
		}
	}
	if c.Passkeys != nil {
		if st.passkeys, err = h.buildPasskeys(st, c.Passkeys, limiter); err != nil {
			return nil, err
		}
		st.passkeyRPID = c.Passkeys.RPID
	}
	return st, nil
}
