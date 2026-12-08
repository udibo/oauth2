//go:build cgo

package docs_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/udibo/oauth2/go/identity"
)

// newPasswordlessService adds sign-in links and emailed codes to the
// password flows. The two hooks stand in for your email provider.
func newPasswordlessService(users accounts, links *identity.DeliveryMessage, codes *identity.CodeDeliveryMessage) (*identity.Service[signUpForm, account], error) {
	otp, err := identity.NewEmailOTP(identity.EmailOTPOptions{Store: identity.NewSingleCodeOTPStore(), Clock: time.Now})
	if err != nil {
		return nil, err
	}
	return identity.NewService(identity.ServiceOptions[signUpForm, account]{
		Users: users,
		Clock: time.Now,
		Mail: &identity.MailOptions{
			BaseURL: "https://auth.example.com/sign-in/link",
			Tokens:  identity.TokenFlow{Store: identity.NewMemoryTokenFlowStore(), Clock: time.Now},
			Deliver: func(_ context.Context, message identity.DeliveryMessage) error {
				*links = message
				return nil
			},
			OTP: otp,
			DeliverCode: func(_ context.Context, message identity.CodeDeliveryMessage) error {
				*codes = message
				return nil
			},
		},
	})
}

// ExampleService_RequestSignInLink signs in by a link bound to the browser
// that asked for it, then by a six-digit code.
func ExampleService_RequestSignInLink() {
	ctx := context.Background()
	dir, err := os.MkdirTemp("", "accounts")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(dir)
	users, err := openAccounts(filepath.Join(dir, "users.db"))
	if err != nil {
		panic(err)
	}
	defer users.db.Close()
	var link identity.DeliveryMessage
	var code identity.CodeDeliveryMessage
	accountsService, err := newPasswordlessService(users, &link, &code)
	if err != nil {
		panic(err)
	}
	id, err := accountsService.SignUp(ctx, "correct horse battery staple", signUpForm{Email: "ada@example.com"})
	if err != nil {
		panic(err)
	}

	// Keep the nonce in a short-lived cookie on the browser that asked; the
	// link carries only its digest.
	bound := identity.NewSignInLinkBinding("")
	nonce := bound.Nonce.Expose()
	if err := accountsService.RequestSignInLink(ctx, "ada@example.com", identity.SignInLinkOptions{Binding: bound.Binding}); err != nil {
		panic(err)
	}
	elsewhere, err := accountsService.ConsumeSignInLink(ctx, link.Token.Expose(), identity.ConsumeSignInLinkOptions{RequireBinding: true})
	if err != nil {
		panic(err)
	}
	fmt.Println("other browser:", elsewhere.Status)
	same, err := accountsService.ConsumeSignInLink(ctx, link.Token.Expose(), identity.ConsumeSignInLinkOptions{Nonce: nonce, RequireBinding: true})
	if err != nil {
		panic(err)
	}
	fmt.Println("same browser:", same.Status, same.UserID == id)

	if err := accountsService.RequestSignInCode(ctx, "ada@example.com"); err != nil {
		panic(err)
	}
	signedIn, err := accountsService.VerifySignInCode(ctx, "ada@example.com", code.Code.Expose())
	if err != nil {
		panic(err)
	}
	fmt.Println("code:", signedIn == id)
	// Output:
	// other browser: other-browser
	// same browser: success true
	// code: true
}
