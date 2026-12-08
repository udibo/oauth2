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
	_, hashErr := PasswordHasher{Iterations: 1}.Hash(ctx, "password")
	_, verifyErr := PasswordHasher{}.Verify(ctx, "password", PasswordCredential{Salt: "00", Hash: "0000000000000000000000000000000000000000000000000000000000000000"})
	for range cap(hashSlots) {
		<-hashSlots
	}
	if !errors.Is(hashErr, context.DeadlineExceeded) || !errors.Is(verifyErr, context.DeadlineExceeded) {
		t.Fatal(hashErr, verifyErr)
	}
	if _, err := (PasswordHasher{Iterations: 1}).Hash(t.Context(), "password"); err != nil {
		t.Fatal(err)
	}
}
