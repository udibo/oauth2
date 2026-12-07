package oauth2_test

import (
	"errors"
	"fmt"
	"testing"

	"github.com/udibo/oauth2/go"
	"go.yaml.in/yaml/v3"
)

func TestExchangeSpec(t *testing.T) {
	body, err := readSpecFile(t, "exchange.yaml")
	if err != nil {
		t.Fatal(err)
	}
	type action struct {
		Consume bool
		Error   *string
	}
	var spec struct {
		Outcomes []struct {
			Outcome string
			Grants  map[string]action
		}
	}
	if err = yaml.Unmarshal(body, &spec); err != nil {
		t.Fatal(err)
	}
	invalid, _ := oauth2.NewError(oauth2.ErrorOptions{Code: "invalid_scope"})
	outage, _ := oauth2.NewError(oauth2.ErrorOptions{Code: "temporarily_unavailable"})
	storage := errors.New("database error")
	for _, row := range spec.Outcomes {
		t.Run(row.Outcome, func(t *testing.T) {
			var result oauth2.CodeExchange
			var failure error
			switch row.Outcome {
			case "exchanged":
				result = oauth2.CodeExchange{Kind: oauth2.Exchanged, Token: &oauth2.Token{AccessToken: oauth2.MustSecret("issued")}}
			case "claimed":
				result.Kind = oauth2.Claimed
			case "refused":
				result = oauth2.CodeExchange{Kind: oauth2.Refused, Refusal: invalid}
			case "refused_server_error":
				result = oauth2.CodeExchange{Kind: oauth2.Refused, Refusal: outage}
			case "failed_client_error":
				failure = fmt.Errorf("store: %w", invalid)
			case "failed_server_error":
				failure = fmt.Errorf("store: %w", outage)
			case "failed_other":
				failure = storage
			default:
				t.Fatalf("new exchange outcome %s", row.Outcome)
			}
			r, err := oauth2.SettleCodeExchange(result, failure)
			for grant, action := range row.Grants {
				if (r.Kind == oauth2.Refused) != action.Consume {
					t.Errorf("%s: wrong consumption instruction", grant)
				}
				switch {
				case action.Error == nil:
					if err != nil || r.Kind != oauth2.Exchanged || r.Token.AccessToken.Expose() != "issued" {
						t.Errorf("%s: did not issue token", grant)
					}
				case *action.Error == "invalid_grant":
					if err != nil || r.Kind != oauth2.Claimed {
						t.Errorf("%s: did not report a claimed code", grant)
					}
				case action.Consume:
					if err != nil || r.Refusal != invalid {
						t.Errorf("%s: lost refusal", grant)
					}
				case *action.Error == "store":
					if !errors.Is(err, outage) {
						t.Errorf("%s: lost store error", grant)
					}
				case *action.Error == "server_error":
					if !errors.Is(err, storage) || oauth2.ProtocolError(err).Code() != "server_error" {
						t.Errorf("%s: wrong operational error", grant)
					}
				default:
					t.Errorf("%s: unknown action %v", grant, action)
				}
			}
		})
	}
	for _, bad := range []oauth2.CodeExchange{{}, {Kind: oauth2.Exchanged}, {Kind: oauth2.Refused}, {Kind: oauth2.Claimed, Token: &oauth2.Token{}}} {
		if r, err := oauth2.SettleCodeExchange(bad, nil); err == nil || r.Kind == oauth2.Exchanged {
			t.Fatal("accepted malformed store outcome")
		}
	}
}
