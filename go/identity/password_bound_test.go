package identity

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestPasswordHashesWaitForAFreeSlot(t *testing.T) {
	for range cap(hashSlots) {
		hashSlots <- struct{}{}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	_, hashErr := PBKDF2PasswordHasher{Iterations: 1}.Hash(ctx, "password")
	_, verifyErr := PBKDF2PasswordHasher{}.Verify(ctx, "password", PasswordCredential{Salt: "00", Hash: "0000000000000000000000000000000000000000000000000000000000000000"})
	for range cap(hashSlots) {
		<-hashSlots
	}
	if !errors.Is(hashErr, context.DeadlineExceeded) || !errors.Is(verifyErr, context.DeadlineExceeded) {
		t.Fatal(hashErr, verifyErr)
	}
	if _, err := (PBKDF2PasswordHasher{Iterations: 1}).Hash(t.Context(), "password"); err != nil {
		t.Fatal(err)
	}
}

func TestLowerCostPasswordVerificationUsesCurrentBudget(t *testing.T) {
	if got := remainingPasswordIterations(600000, 100000); got != 500001 {
		t.Fatalf("remaining iterations = %d", got)
	}
	if got := remainingPasswordIterations(600000, 600000); got != 1 {
		t.Fatalf("current credential added %d iterations", got)
	}
	if got := remainingPasswordIterations(600000, 700000); got != 0 {
		t.Fatalf("stronger credential added %d iterations", got)
	}
}
