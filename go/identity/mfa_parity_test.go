package identity_test

import (
	"context"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/identity"
)

func TestRecoveryCodesAreUniqueUnambiguousAndAlignedWithTheirHashes(t *testing.T) {
	codes, err := identity.NewRecoveryCodes(10)
	if err != nil || len(codes) != 10 {
		t.Fatal(len(codes), err)
	}
	seen := map[string]bool{}
	for _, c := range codes {
		plain := c.Code.Expose()
		if seen[plain] {
			t.Fatal("duplicate recovery code")
		}
		seen[plain] = true
		if len(plain) != 17 || plain[8] != '-' {
			t.Fatalf("recovery code shape %q", plain)
		}
		normalized := identity.NormalizeRecoveryCode(plain)
		if len(normalized) != identity.RecoveryCodeLength || strings.ContainsAny(normalized, "ILOU") {
			t.Fatalf("recovery code alphabet %q", normalized)
		}
		if c.Hash != identity.RecoveryHash(plain) {
			t.Fatal("hash not aligned with its code")
		}
	}
	if custom, err := identity.NewRecoveryCodes(3); err != nil || len(custom) != 3 {
		t.Fatal(len(custom), err)
	}
	for _, n := range []int{0, -1} {
		if _, err := identity.NewRecoveryCodes(n); err == nil {
			t.Fatal("accepted a nonpositive count", n)
		}
	}
}

func TestRecoveryCodeNormalizationAndHashing(t *testing.T) {
	if got := identity.NormalizeRecoveryCode(" abcd-efgh 2345\tjkmn "); got != "ABCDEFGH2345JKMN" {
		t.Fatal(got)
	}
	sum := sha256.Sum256([]byte("ABCDEFGH2345JKMN"))
	if identity.RecoveryHash("abcd-efgh-2345-jkmn") != hex.EncodeToString(sum[:]) {
		t.Fatal("hash is not the hex SHA-256 of the normalized code")
	}
	if identity.RecoveryHash("ABCDEFGH2345JKMN") != identity.RecoveryHash("abcdefgh-2345jkmn") {
		t.Fatal("hash depends on case or separators")
	}
	if identity.RecoveryHash("ABCDEFGH2345JKMN") == identity.RecoveryHash("ABCDEFGH2345JKMP") {
		t.Fatal("different codes share a hash")
	}
}

func TestMatchRecoveryCodeReportsTheIndexAndRefusesUnknownCodes(t *testing.T) {
	hashes := []string{identity.RecoveryHash("AAAAAAAA-BBBBBBBB"), identity.RecoveryHash("CCCCCCCC-DDDDDDDD")}
	if i, ok := identity.MatchRecoveryCode("cccccccc dddddddd", hashes); !ok || i != 1 {
		t.Fatal(i, ok)
	}
	if i, ok := identity.MatchRecoveryCode("CCCCCCCCDDDDDDDD", hashes); !ok || i != 1 {
		t.Fatal(i, ok)
	}
	if _, ok := identity.MatchRecoveryCode("EEEEEEEE-FFFFFFFF", hashes); ok {
		t.Fatal("matched an unknown code")
	}
	if _, ok := identity.MatchRecoveryCode("AAAAAAAA-BBBBBBBB", nil); ok {
		t.Fatal("matched against an empty set")
	}
}

func TestRecoveryCodesRedactWhenPrinted(t *testing.T) {
	codes, _ := identity.NewRecoveryCodes(1)
	for _, printed := range []string{fmt.Sprint(codes), fmt.Sprintf("%+v", codes[0]), fmt.Sprintf("%#v", codes[0])} {
		if strings.Contains(printed, codes[0].Code.Expose()) {
			t.Fatal("printed a recovery code")
		}
	}
}

func TestTOTPMatchesTheRFC6238AppendixBVectors(t *testing.T) {
	seeds := map[string]string{
		"SHA-1":   "12345678901234567890",
		"SHA-256": "12345678901234567890123456789012",
		"SHA-512": "1234567890123456789012345678901234567890123456789012345678901234",
	}
	vectors := []struct {
		at    int64
		codes map[string]string
	}{
		{59, map[string]string{"SHA-1": "94287082", "SHA-256": "46119246", "SHA-512": "90693936"}},
		{1111111109, map[string]string{"SHA-1": "07081804", "SHA-256": "68084774", "SHA-512": "25091201"}},
		{1111111111, map[string]string{"SHA-1": "14050471", "SHA-256": "67062674", "SHA-512": "99943326"}},
		{1234567890, map[string]string{"SHA-1": "89005924", "SHA-256": "91819424", "SHA-512": "93441116"}},
		{2000000000, map[string]string{"SHA-1": "69279037", "SHA-256": "90698825", "SHA-512": "38618901"}},
		{20000000000, map[string]string{"SHA-1": "65353130", "SHA-256": "77737706", "SHA-512": "47863826"}},
	}
	for _, v := range vectors {
		for alg, want := range v.codes {
			totp := identity.TOTP{Algorithm: alg, Digits: 8}
			got, err := totp.Code([]byte(seeds[alg]), time.Unix(v.at, 0))
			if err != nil || got != want {
				t.Fatalf("%s at %d: got %q %v, want %q", alg, v.at, got, err, want)
			}
		}
	}
}

func TestTOTPSecretsDecodeLeniently(t *testing.T) {
	raw := []byte("12345678901234567890")
	unpadded := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)
	padded := base32.StdEncoding.EncodeToString(raw[:7])
	for _, s := range []string{unpadded, strings.ToLower(unpadded), " " + unpadded[:8] + " " + unpadded[8:] + "\n"} {
		got, err := identity.DecodeTOTPSecret(s)
		if err != nil || string(got) != string(raw) {
			t.Fatalf("%q: %v", s, err)
		}
	}
	if got, err := identity.DecodeTOTPSecret(padded); err != nil || string(got) != string(raw[:7]) {
		t.Fatal(padded, err)
	}
	for _, s := range []string{"", "====", "not base32!", "01890189"} {
		if _, err := identity.DecodeTOTPSecret(s); err == nil {
			t.Fatalf("decoded %q", s)
		}
	}
}

func TestNewTOTPSecretIs160RandomBitsInUnpaddedBase32(t *testing.T) {
	a, b := identity.NewTOTPSecret(), identity.NewTOTPSecret()
	if a == b {
		t.Fatal("repeated secret")
	}
	raw, err := identity.DecodeTOTPSecret(a)
	if err != nil || len(raw) != 20 || strings.Contains(a, "=") || base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw) != a {
		t.Fatal(len(raw), err, a)
	}
}

func TestTOTPDefaultsToSixZeroPaddedDigits(t *testing.T) {
	secret := []byte("12345678901234567890")
	for step := int64(0); step < 5000; step++ {
		code, err := identity.TOTP{}.Code(secret, time.Unix(step*30, 0))
		if err != nil || len(code) != 6 {
			t.Fatal(code, err)
		}
		if code[0] == '0' {
			return
		}
	}
	t.Fatal("no zero-padded code in 5000 steps")
}

func TestTOTPMatchWindowAndInputShape(t *testing.T) {
	secret := []byte("12345678901234567890")
	var totp identity.TOTP
	now := time.Unix(1_700_000_010, 0)
	step := now.Unix() / 30
	codeAt := func(offset int64) string {
		c, err := totp.Code(secret, time.Unix((step+offset)*30, 0))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	match := func(code string, window int) (int64, bool) {
		t.Helper()
		got, ok, err := totp.Match(secret, code, now, window)
		if err != nil {
			t.Fatal(err)
		}
		return got, ok
	}
	if got, ok := match(codeAt(0), 1); !ok || got != step {
		t.Fatal(got, ok)
	}
	for _, offset := range []int64{-1, 1} {
		if got, ok := match(codeAt(offset), 1); !ok || got != step+offset {
			t.Fatal(offset, got, ok)
		}
		if _, ok := match(codeAt(offset), 0); ok {
			t.Fatal("zero window accepted a neighboring step", offset)
		}
	}
	for _, offset := range []int64{-2, 2} {
		if _, ok := match(codeAt(offset), 1); ok {
			t.Fatal("default window accepted two steps away", offset)
		}
		if got, ok := match(codeAt(offset), 2); !ok || got != step+offset {
			t.Fatal("wider window refused", offset)
		}
	}
	c := codeAt(0)
	if _, ok := match(c[:3]+" "+c[3:], 1); !ok {
		t.Fatal("refused a code pasted with grouping")
	}
	for _, bad := range []string{"", "12345", "1234567", "abcdef", c + "0"} {
		if _, ok := match(bad, 1); ok {
			t.Fatalf("accepted %q", bad)
		}
	}
	for _, window := range []int{-1, 11} {
		if _, _, err := totp.Match(secret, c, now, window); err == nil {
			t.Fatal("accepted window", window)
		}
	}
	if _, _, err := totp.Match(nil, c, now, 1); err == nil {
		t.Fatal("matched with an empty key")
	}
}

func TestTOTPPrefersTheNewestStepWhenAdjacentStepsShareACode(t *testing.T) {
	secret := []byte("12345678901234567890")
	var totp identity.TOTP
	const newer = 910738
	older, _ := totp.Code(secret, time.Unix((newer-1)*30, 0))
	code, _ := totp.Code(secret, time.Unix(newer*30, 0))
	if older != code {
		t.Fatal("fixture steps no longer share a code")
	}
	if got, ok, err := totp.Match(secret, code, time.Unix(newer*30, 0), 1); err != nil || !ok || got != newer {
		t.Fatalf("matched step %d, want the newer %d (%v)", got, newer, err)
	}
}

func TestTOTPNeverUsesStepsBefore1970(t *testing.T) {
	secret := []byte("12345678901234567890")
	var totp identity.TOTP
	first, _ := totp.Code(secret, time.Unix(0, 0))
	if got, ok, err := totp.Match(secret, first, time.Unix(10, 0), 1); err != nil || !ok || got != 0 {
		t.Fatal(got, ok, err)
	}
	if _, err := totp.Code(secret, time.Unix(-1, 0)); err == nil {
		t.Fatal("minted a code before 1970")
	}
	if _, _, err := totp.Match(secret, first, time.Unix(-1, 0), 1); err == nil {
		t.Fatal("matched before 1970")
	}
}

func TestTOTPRejectsUnsupportedParameters(t *testing.T) {
	for _, totp := range []identity.TOTP{{Digits: 5}, {Digits: 9}, {Period: 1500 * time.Millisecond}, {Period: -time.Second}, {Algorithm: "MD5"}} {
		if _, err := totp.Code([]byte("k"), time.Unix(0, 0)); err == nil {
			t.Fatalf("accepted %+v", totp)
		}
	}
}

func TestProvisioningURIEncodesLabelsAndParameters(t *testing.T) {
	secret := strings.ToLower(identity.NewTOTPSecret()) + "===="
	uri, err := identity.TOTP{Algorithm: "SHA-256", Digits: 8, Period: time.Minute}.ProvisioningURI(secret, "Acme & Co", "ada@example.com")
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(uri)
	if err != nil || u.Scheme != "otpauth" || u.Host != "totp" {
		t.Fatal(uri, err)
	}
	if !strings.HasPrefix(uri, "otpauth://totp/Acme%20%26%20Co:ada%40example.com?") {
		t.Fatal(uri)
	}
	q := u.Query()
	want := map[string]string{"issuer": "Acme & Co", "algorithm": "SHA256", "digits": "8", "period": "60", "secret": strings.ToUpper(strings.TrimRight(secret, "="))}
	for k, v := range want {
		if q.Get(k) != v {
			t.Fatalf("%s = %q, want %q", k, q.Get(k), v)
		}
	}
	defaults, _ := identity.TOTP{}.ProvisioningURI(identity.NewTOTPSecret(), "I", "A")
	if q, _ := url.ParseQuery(defaults[strings.Index(defaults, "?")+1:]); q.Get("algorithm") != "SHA1" || q.Get("digits") != "6" || q.Get("period") != "30" {
		t.Fatal(defaults)
	}
	for _, bad := range []struct{ secret, issuer, account string }{
		{"not base32&digits=6", "I", "A"},
		{"", "I", "A"},
		{"====", "I", "A"},
		{identity.NewTOTPSecret(), "", "A"},
		{identity.NewTOTPSecret(), "I", ""},
	} {
		if got, err := (identity.TOTP{}).ProvisioningURI(bad.secret, bad.issuer, bad.account); err == nil {
			t.Fatalf("built %q", got)
		}
	}
}

// faultyMFAStore wraps the memory store so a test can fail or observe one
// operation.
type faultyMFAStore struct {
	*identity.MemoryMFAStore
	mu                                 sync.Mutex
	spends                             int
	failSpend, failRotate, failConfirm bool
	getTOTP                            func(context.Context, string) (*identity.TOTPRecord, error)
}

func (s *faultyMFAStore) GetTOTP(ctx context.Context, user string) (*identity.TOTPRecord, error) {
	if s.getTOTP != nil {
		return s.getTOTP(ctx, user)
	}
	return s.MemoryMFAStore.GetTOTP(ctx, user)
}
func (s *faultyMFAStore) SpendRecoveryHash(ctx context.Context, user, secret, hash string) (int, bool, error) {
	s.mu.Lock()
	s.spends++
	fail := s.failSpend
	s.mu.Unlock()
	if fail {
		return 0, false, errors.New("store unavailable")
	}
	return s.MemoryMFAStore.SpendRecoveryHash(ctx, user, secret, hash)
}
func (s *faultyMFAStore) RotateRecoveryHashes(ctx context.Context, user, secret string, hashes []string) (bool, error) {
	if s.failRotate {
		return false, errors.New("store unavailable")
	}
	return s.MemoryMFAStore.RotateRecoveryHashes(ctx, user, secret, hashes)
}
func (s *faultyMFAStore) ConfirmMFA(ctx context.Context, user, secret string, step int64, hashes []string) (bool, error) {
	if s.failConfirm {
		return false, errors.New("store unavailable")
	}
	return s.MemoryMFAStore.ConfirmMFA(ctx, user, secret, step, hashes)
}

// countingLimiter allows limit attempts per key and counts resets.
type countingLimiter struct {
	mu        sync.Mutex
	limit     int
	counts    map[string]int
	resets    int
	failReset bool
	failCheck error
}

func (l *countingLimiter) Check(_ context.Context, key string) (identity.RateLimitResult, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.counts == nil {
		l.counts = map[string]int{}
	}
	l.counts[key]++
	if l.failCheck != nil {
		return identity.RateLimitResult{}, l.failCheck
	}
	return identity.RateLimitResult{Allowed: l.counts[key] <= l.limit, RetryAfter: time.Minute}, nil
}
func (l *countingLimiter) Reset(_ context.Context, key string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.resets++
	delete(l.counts, key)
	if l.failReset {
		return errors.New("reset unavailable")
	}
	return nil
}

type mfaFixture struct {
	t       *testing.T
	now     time.Time
	store   *faultyMFAStore
	limiter *countingLimiter
	events  []identity.MFAEvent
	options identity.MFAOptions
	s       *identity.MFAService
}

func newMFAFixture(t *testing.T, edit func(*identity.MFAOptions)) *mfaFixture {
	f := &mfaFixture{t: t, now: time.Unix(1_700_000_000, 0), store: &faultyMFAStore{MemoryMFAStore: identity.NewMemoryMFAStore()}, limiter: &countingLimiter{limit: 100}}
	f.options = identity.MFAOptions{Store: f.store, Clock: func() time.Time { return f.now }, Limiter: f.limiter, RecoveryCodeCount: 4, OnEvent: func(_ context.Context, e identity.MFAEvent) { f.events = append(f.events, e) }}
	if edit != nil {
		edit(&f.options)
	}
	var err error
	if f.s, err = identity.NewMFAService(f.options); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *mfaFixture) code(secret string, at time.Time) string {
	f.t.Helper()
	key, err := identity.DecodeTOTPSecret(secret)
	if err != nil {
		f.t.Fatal(err)
	}
	c, err := f.options.TOTP.Code(key, at)
	if err != nil {
		f.t.Fatal(err)
	}
	return c
}

// enroll confirms TOTP for user and returns the secret and recovery codes.
func (f *mfaFixture) enroll(user string) (string, []string) {
	f.t.Helper()
	start, err := f.s.StartEnrollment(f.t.Context(), user, "Example", user)
	if err != nil {
		f.t.Fatal(err)
	}
	confirm, err := f.s.ConfirmEnrollment(f.t.Context(), user, f.code(start.Secret.Expose(), f.now))
	if err != nil || !confirm.Confirmed {
		f.t.Fatal(confirm.Confirmed, err)
	}
	f.now = f.now.Add(30 * time.Second)
	var codes []string
	for _, c := range confirm.RecoveryCodes {
		codes = append(codes, c.Expose())
	}
	return start.Secret.Expose(), codes
}

func (f *mfaFixture) verify(user, code string, method identity.MFAMethod) identity.MFAVerification {
	f.t.Helper()
	r, err := f.s.Verify(f.t.Context(), user, code, method)
	if err != nil {
		f.t.Fatal(err)
	}
	return r
}

func TestMFAAcceptsRecoveryCodesInAnyCaseAndWithoutSeparators(t *testing.T) {
	f := newMFAFixture(t, nil)
	_, codes := f.enroll("u")
	if r := f.verify("u", strings.ToLower(strings.ReplaceAll(codes[0], "-", "")), ""); !r.Valid || r.Method != identity.FactorRecovery || r.RemainingRecoveryCodes != 3 {
		t.Fatal(r)
	}
}

func TestMFAIgnoresAPendingSecretUntilEnrollmentIsConfirmed(t *testing.T) {
	f := newMFAFixture(t, nil)
	start, _ := f.s.StartEnrollment(t.Context(), "u", "Example", "u")
	if r := f.verify("u", f.code(start.Secret.Expose(), f.now), ""); r.Valid || r.Reason != "invalid" {
		t.Fatal(r)
	}
}

func TestMFAConfirmationRefusals(t *testing.T) {
	f := newMFAFixture(t, nil)
	ctx := t.Context()
	if c, err := f.s.ConfirmEnrollment(ctx, "u", "123456"); err != nil || c.Confirmed {
		t.Fatal("confirmed without a pending enrollment", c, err)
	}
	start, _ := f.s.StartEnrollment(ctx, "u", "Example", "u")
	good := f.code(start.Secret.Expose(), f.now)
	wrong := fmt.Sprintf("%06d", (atoi(good)+1)%1_000_000)
	if c, err := f.s.ConfirmEnrollment(ctx, "u", wrong); err != nil || c.Confirmed {
		t.Fatal(c, err)
	}
	if st, _ := f.s.Status(ctx, "u"); st != identity.MFAPending {
		t.Fatal(st)
	}
	replacement, _ := f.s.StartEnrollment(ctx, "u", "Example", "u")
	if c, err := f.s.ConfirmEnrollment(ctx, "u", good); err != nil || c.Confirmed {
		t.Fatal("confirmed with a code for a replaced pending secret")
	}
	if c, err := f.s.ConfirmEnrollment(ctx, "u", f.code(replacement.Secret.Expose(), f.now)); err != nil || !c.Confirmed {
		t.Fatal(c, err)
	}
	var account *identity.AccountError
	if _, err := f.s.ConfirmEnrollment(ctx, "u", good); !errors.As(err, &account) || account.Code != "mfa_already_enrolled" {
		t.Fatal(err)
	}
}

func mustSecret(t *testing.T, value string) oauth2.Secret {
	t.Helper()
	s, err := oauth2.NewSecret(value)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func atoi(s string) int {
	n := 0
	for _, c := range s {
		n = n*10 + int(c-'0')
	}
	return n
}

func TestMFAAllowsAFreshEnrollmentAfterDisable(t *testing.T) {
	f := newMFAFixture(t, nil)
	_, codes := f.enroll("u")
	if err := f.s.Disable(t.Context(), "u"); err != nil {
		t.Fatal(err)
	}
	if r := f.verify("u", codes[0], ""); r.Valid {
		t.Fatal("recovery code survived disable")
	}
	secret, _ := f.enroll("u")
	if r := f.verify("u", f.code(secret, f.now), ""); !r.Valid {
		t.Fatal(r)
	}
}

func TestMFARefusesTheConfirmationCodeAsTheFirstVerification(t *testing.T) {
	f := newMFAFixture(t, nil)
	start, _ := f.s.StartEnrollment(t.Context(), "u", "Example", "u")
	code := f.code(start.Secret.Expose(), f.now)
	if c, err := f.s.ConfirmEnrollment(t.Context(), "u", code); err != nil || !c.Confirmed {
		t.Fatal(c, err)
	}
	if r := f.verify("u", code, ""); r.Valid || r.Reason != "replayed" {
		t.Fatal(r)
	}
}

func TestMFAScopesVerificationToTheRequestedMethod(t *testing.T) {
	f := newMFAFixture(t, nil)
	secret, codes := f.enroll("u")
	totp := f.code(secret, f.now)
	if r := f.verify("u", totp, identity.FactorRecovery); r.Valid {
		t.Fatal("recovery scope accepted a TOTP code")
	}
	if r := f.verify("u", totp, identity.FactorTOTP); !r.Valid {
		t.Fatal("a TOTP code tried as a recovery code spent the replay guard", r)
	}
	if r := f.verify("u", codes[0], identity.FactorTOTP); r.Valid {
		t.Fatal("TOTP scope accepted a recovery code")
	}
	if r := f.verify("u", codes[0], identity.FactorRecovery); !r.Valid || r.RemainingRecoveryCodes != 3 {
		t.Fatal("a recovery code tried under TOTP scope was consumed", r)
	}
	if _, err := f.s.Verify(t.Context(), "u", totp, "sms"); err == nil {
		t.Fatal("accepted an unknown method")
	}
}

func TestMFARegeneratingWithoutAnActiveEnrollmentIsATypedError(t *testing.T) {
	f := newMFAFixture(t, nil)
	var account *identity.AccountError
	if _, err := f.s.RegenerateRecoveryCodes(t.Context(), "u"); !errors.As(err, &account) || account.Code != "mfa_not_enrolled" {
		t.Fatal(err)
	}
	f.s.StartEnrollment(t.Context(), "u", "Example", "u")
	if _, err := f.s.RegenerateRecoveryCodes(t.Context(), "u"); !errors.As(err, &account) || account.Code != "mfa_not_enrolled" {
		t.Fatal("regenerated for a pending enrollment", err)
	}
}

func TestMFARateLimitsVerifyAndConfirmPerUser(t *testing.T) {
	f := newMFAFixture(t, nil)
	f.limiter.limit = 2
	start, _ := f.s.StartEnrollment(t.Context(), "u", "Example", "u")
	for range 2 {
		f.s.ConfirmEnrollment(t.Context(), "u", "000000")
	}
	var account *identity.AccountError
	_, err := f.s.ConfirmEnrollment(t.Context(), "u", f.code(start.Secret.Expose(), f.now))
	if !errors.As(err, &account) || account.Code != "rate_limited" || account.RetryAfter != time.Minute {
		t.Fatal("confirmation shares no window", err)
	}
	if _, err := f.s.Verify(t.Context(), "u", "000000", ""); !errors.As(err, &account) || account.Code != "rate_limited" {
		t.Fatal("verify does not share the confirmation window", err)
	}
	if _, err := f.s.Verify(t.Context(), "other", "000000", ""); err != nil {
		t.Fatal("the limit is not per user", err)
	}
	if e := f.events[len(f.events)-2]; e.Type != "mfa.verify.rate_limited" || e.RetryAfter != time.Minute || !e.Enforced {
		t.Fatal(f.events)
	}
}

func TestMFAResetsTheWindowOnEverySuccess(t *testing.T) {
	f := newMFAFixture(t, nil)
	f.limiter.limit = 3
	secret, codes := f.enroll("u")
	if f.limiter.resets != 1 {
		t.Fatal("confirmation did not reset the window", f.limiter.resets)
	}
	f.verify("u", "000000", "")
	f.verify("u", f.code(secret, f.now), "")
	if f.limiter.resets != 2 || f.limiter.counts["mfa:verify:u"] != 0 {
		t.Fatal("TOTP success did not reset", f.limiter.resets)
	}
	f.verify("u", "000000", "")
	f.verify("u", codes[0], "")
	if f.limiter.resets != 3 {
		t.Fatal("recovery success did not reset", f.limiter.resets)
	}
}

func TestMFAFinishesASpentVerificationWhenTheLimiterResetFails(t *testing.T) {
	f := newMFAFixture(t, nil)
	secret, codes := f.enroll("u")
	f.limiter.failReset = true
	if r := f.verify("u", f.code(secret, f.now), ""); !r.Valid {
		t.Fatal(r)
	}
	if r := f.verify("u", codes[0], ""); !r.Valid {
		t.Fatal(r)
	}
}

func TestMFALogOnlyAdmitsLimitedAttempts(t *testing.T) {
	f := newMFAFixture(t, func(o *identity.MFAOptions) { o.LogOnly = true })
	f.limiter.limit = 0
	secret, _ := f.enroll("u")
	if r := f.verify("u", f.code(secret, f.now), ""); !r.Valid {
		t.Fatal(r)
	}
	if e := f.events[len(f.events)-2]; e.Type != "mfa.verify.rate_limited" || e.Enforced {
		t.Fatal(f.events)
	}
}

func TestMFAEmitsEventsForEachOutcomeWithoutCodes(t *testing.T) {
	f := newMFAFixture(t, nil)
	secret, codes := f.enroll("u")
	f.verify("u", "000000", "")
	f.verify("u", f.code(secret, f.now), "")
	f.verify("u", f.code(secret, f.now), "")
	f.verify("u", codes[0], "")
	if _, err := f.s.RegenerateRecoveryCodes(t.Context(), "u"); err != nil {
		t.Fatal(err)
	}
	if err := f.s.Disable(t.Context(), "u"); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range f.events {
		got = append(got, e.Type+"/"+e.Method+"/"+e.Reason)
		if e.UserID != "u" || strings.Contains(fmt.Sprintf("%+v", e), secret) {
			t.Fatal(e)
		}
	}
	want := "mfa.enrollment.confirmed//,mfa.verify.failed//invalid,mfa.verify.succeeded/totp/,mfa.verify.failed//replayed,mfa.verify.succeeded/recovery/,mfa.recovery_codes.regenerated//,mfa.disabled//"
	if strings.Join(got, ",") != want {
		t.Fatalf("got  %s\nwant %s", strings.Join(got, ","), want)
	}
	if f.events[4].RemainingRecoveryCodes != 3 {
		t.Fatal(f.events[4])
	}
}

func TestMFAAppliesConfiguredTOTPOptions(t *testing.T) {
	f := newMFAFixture(t, func(o *identity.MFAOptions) {
		o.TOTP = identity.TOTP{Algorithm: "SHA-256", Digits: 8, Period: time.Minute}
	})
	start, err := f.s.StartEnrollment(t.Context(), "u", "Example", "u")
	if err != nil || !strings.Contains(start.ProvisioningURI.Expose(), "digits=8") || !strings.Contains(start.ProvisioningURI.Expose(), "period=60") {
		t.Fatal(err)
	}
	code := f.code(start.Secret.Expose(), f.now)
	if len(code) != 8 {
		t.Fatal(code)
	}
	if c, err := f.s.ConfirmEnrollment(t.Context(), "u", code); err != nil || !c.Confirmed {
		t.Fatal(c, err)
	}
	if _, err := identity.NewMFAService(identity.MFAOptions{Store: f.store, Clock: time.Now, TOTP: identity.TOTP{Digits: 4}}); err == nil {
		t.Fatal("accepted invalid TOTP options")
	}
}

func TestMFAKeepsStatePerUser(t *testing.T) {
	f := newMFAFixture(t, nil)
	secret, codes := f.enroll("a")
	if st, _ := f.s.Status(t.Context(), "b"); st != identity.MFANone {
		t.Fatal(st)
	}
	if r := f.verify("b", f.code(secret, f.now), ""); r.Valid {
		t.Fatal("another user's TOTP code verified")
	}
	if r := f.verify("b", codes[0], ""); r.Valid {
		t.Fatal("another user's recovery code verified")
	}
}

func TestMFARefusesStaleRecoveryHashesWithoutAnActiveCredential(t *testing.T) {
	f := newMFAFixture(t, nil)
	codes, _ := identity.NewRecoveryCodes(1)
	if err := f.store.SetRecoveryHashes(t.Context(), "u", []string{codes[0].Hash}); err != nil {
		t.Fatal(err)
	}
	if r := f.verify("u", codes[0].Code.Expose(), ""); r.Valid || r.Reason != "invalid" {
		t.Fatal(r)
	}
	if f.events[len(f.events)-1].Reason != "invalid" {
		t.Fatal(f.events)
	}
}

func TestMFASkipsTheRecoveryLookupForCodesThatCannotBeRecoveryCodes(t *testing.T) {
	f := newMFAFixture(t, nil)
	f.enroll("u")
	f.verify("u", "123456", "")
	f.verify("u", "short", identity.FactorRecovery)
	if f.store.spends != 0 {
		t.Fatal("looked up a code of the wrong length", f.store.spends)
	}
}

func TestMFALeavesARecoveryCodeUsableWhenSpendingItFails(t *testing.T) {
	f := newMFAFixture(t, nil)
	_, codes := f.enroll("u")
	f.store.failSpend = true
	if _, err := f.s.Verify(t.Context(), "u", codes[0], ""); err == nil {
		t.Fatal("hid a store failure")
	}
	f.store.failSpend = false
	if r := f.verify("u", codes[0], ""); !r.Valid || r.RemainingRecoveryCodes != 3 {
		t.Fatal(r)
	}
}

func TestMFAAcceptsOneOfTwoConcurrentRedemptionsOfARecoveryCode(t *testing.T) {
	f := newMFAFixture(t, func(o *identity.MFAOptions) { o.OnEvent = nil })
	_, codes := f.enroll("u")
	var wg sync.WaitGroup
	results := make([]bool, 8)
	for i := range results {
		wg.Go(func() {
			r, err := f.s.Verify(context.Background(), "u", codes[0], identity.FactorRecovery)
			results[i] = err == nil && r.Valid
		})
	}
	wg.Wait()
	n := 0
	for _, ok := range results {
		if ok {
			n++
		}
	}
	if n != 1 {
		t.Fatal("redemptions accepted:", n)
	}
}

func TestMFAKeepsTheOldRecoveryCodesWhenRegeneratingFails(t *testing.T) {
	f := newMFAFixture(t, nil)
	_, codes := f.enroll("u")
	f.store.failRotate = true
	if _, err := f.s.RegenerateRecoveryCodes(t.Context(), "u"); err == nil {
		t.Fatal("hid a store failure")
	}
	if r := f.verify("u", codes[0], ""); !r.Valid {
		t.Fatal(r)
	}
}

func TestMFAEnrollmentCanBeRetriedAfterAFailedConfirmationWrite(t *testing.T) {
	f := newMFAFixture(t, nil)
	start, _ := f.s.StartEnrollment(t.Context(), "u", "Example", "u")
	code := f.code(start.Secret.Expose(), f.now)
	f.store.failConfirm = true
	if _, err := f.s.ConfirmEnrollment(t.Context(), "u", code); err == nil {
		t.Fatal("hid a store failure")
	}
	if st, _ := f.s.Status(t.Context(), "u"); st != identity.MFAPending {
		t.Fatal(st)
	}
	f.store.failConfirm = false
	if c, err := f.s.ConfirmEnrollment(t.Context(), "u", code); err != nil || !c.Confirmed {
		t.Fatal(c, err)
	}
}

func TestMFAAcceptsACodeOneStepOldByDefault(t *testing.T) {
	f := newMFAFixture(t, nil)
	start, _ := f.s.StartEnrollment(t.Context(), "u", "Example", "u")
	old := f.code(start.Secret.Expose(), f.now.Add(-30*time.Second))
	if c, err := f.s.ConfirmEnrollment(t.Context(), "u", old); err != nil || !c.Confirmed {
		t.Fatal(c, err)
	}
	f.now = f.now.Add(90 * time.Second)
	if r := f.verify("u", f.code(start.Secret.Expose(), f.now.Add(-30*time.Second)), ""); !r.Valid {
		t.Fatal(r)
	}
}

func TestMFAFailsClosedWhenTheStoredSecretDoesNotDecode(t *testing.T) {
	for _, secret := range []string{"====", "not base32!"} {
		f := newMFAFixture(t, nil)
		f.store.getTOTP = func(context.Context, string) (*identity.TOTPRecord, error) {
			return &identity.TOTPRecord{Secret: mustSecret(t, secret)}, nil
		}
		if r, err := f.s.Verify(t.Context(), "u", "123456", ""); err == nil || r.Valid {
			t.Fatal(secret, r, err)
		}
	}
}

func TestMFALimiterFailureFailsClosedUnlessLogOnly(t *testing.T) {
	down := errors.New("limiter backend down")
	for _, logOnly := range []bool{false, true} {
		f := newMFAFixture(t, func(o *identity.MFAOptions) { o.LogOnly = logOnly })
		secret, _ := f.enroll("u")
		f.limiter.failCheck = down
		f.events = nil
		r, err := f.s.Verify(t.Context(), "u", f.code(secret, f.now), "")
		var limited *identity.AccountError
		if logOnly && (err != nil || !r.Valid) {
			t.Fatal("log-only refused on a limiter failure", r, err)
		}
		if !logOnly && (!errors.As(err, &limited) || limited.Code != "rate_limited" || !errors.Is(err, down)) {
			t.Fatal("limiter failure admitted", r, err)
		}
		for _, e := range f.events {
			if e.Type == "mfa.verify.rate_limited" {
				t.Fatal("a failed check is not a rate-limit decision", f.events)
			}
		}
	}
	f := newMFAFixture(t, nil)
	secret, _ := f.enroll("u")
	f.limiter.failCheck = &identity.AccountError{Code: "invalid_token"}
	_, err := f.s.Verify(t.Context(), "u", f.code(secret, f.now), "")
	var e *identity.AccountError
	if !errors.As(err, &e) || e.Code != "invalid_token" {
		t.Fatal(err)
	}
}
