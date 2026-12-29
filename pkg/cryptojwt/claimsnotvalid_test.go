package cryptojwt_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sgaunet/jwt-cli/pkg/cryptojwt"
)

// decodeWithClaims signs payload and decodes it with claims validation on, so
// that whatever fails is the claims.
func decodeWithClaims(t *testing.T, payload string, skew time.Duration) error {
	t.Helper()
	codec := cryptojwt.NewHS256EncoderWithValidation([]byte(strongSecret), false,
		cryptojwt.ValidationOptions{ValidateClaims: true, ClockSkew: skew})
	token, err := codec.Encode(payload)
	if err != nil {
		t.Fatalf("Failed to encode: %v", err)
	}
	_, err = codec.Decode(token)
	return err
}

// TestClaimsNotValid covers the sentinel that tells a token refused for its
// claims from one that is malformed or badly signed. Both keep matching
// ErrInvalidToken, which is what callers tested for before it existed.
func TestClaimsNotValid(t *testing.T) {
	now := time.Now().Unix()

	tests := []struct {
		name    string
		payload string
	}{
		{"expired", fmt.Sprintf(`{"exp":%d}`, now-3600)},
		{"exp of zero", `{"exp":0}`},
		{"not valid yet", fmt.Sprintf(`{"nbf":%d}`, now+3600)},
		{"issued in the future", fmt.Sprintf(`{"iat":%d}`, now+3600)},
		{"out of range", `{"nbf":9223372036854775807}`},
		{"not a number", `{"exp":"tomorrow"}`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := decodeWithClaims(t, tt.payload, 0)
			if err == nil {
				t.Fatal("Expected the token to be rejected")
			}
			for _, sentinel := range []error{cryptojwt.ErrClaimsNotValid, cryptojwt.ErrInvalidToken} {
				if !errors.Is(err, sentinel) {
					t.Errorf("Expected %q to be wrapped, got: %v", sentinel, err)
				}
			}
			// The sentinel is for errors.Is alone: the message predates it.
			if strings.Contains(err.Error(), cryptojwt.ErrClaimsNotValid.Error()) {
				t.Errorf("Expected the message to stay unchanged, got: %v", err)
			}
		})
	}
}

// TestClaimsNotValidExcludesOtherFailures is the other half: the sentinel would
// be worthless if a forged or malformed token matched it too.
func TestClaimsNotValidExcludesOtherFailures(t *testing.T) {
	opts := cryptojwt.ValidationOptions{ValidateClaims: true}
	expired, err := cryptojwt.NewHS256Encoder([]byte(strongSecret)).Encode(`{"exp":1}`)
	if err != nil {
		t.Fatalf("Failed to encode: %v", err)
	}
	otherSecret := "f" + strongSecret[1:]

	tests := []struct {
		name   string
		secret string
		token  string
	}{
		{"wrong secret on an expired token", otherSecret, expired},
		{"malformed token", strongSecret, "not.a.token"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := cryptojwt.NewHS256DecoderWithValidation([]byte(tt.secret), false, opts).Decode(tt.token)
			if !errors.Is(err, cryptojwt.ErrInvalidToken) {
				t.Errorf("Expected ErrInvalidToken, got: %v", err)
			}
			if errors.Is(err, cryptojwt.ErrClaimsNotValid) {
				t.Errorf("Expected no ErrClaimsNotValid, got: %v", err)
			}
		})
	}
}

// TestTimeClaimBoundaries pins the exact second at which each time claim starts
// or stops being satisfied, which the README documents: exp is exclusive, nbf
// and iat are inclusive.
//
// The clock inside a synctest bubble only moves when the test sleeps, so "now"
// is the same instant for the payload and for the validator.
func TestTimeClaimBoundaries(t *testing.T) {
	tests := []struct {
		name   string
		claim  string
		offset int64 // seconds from now
		skew   time.Duration
		valid  bool
	}{
		{"exp one second ahead", "exp", 1, 0, true},
		{"exp now", "exp", 0, 0, false},
		{"exp inside the skew", "exp", -59, time.Minute, true},
		{"exp at the edge of the skew", "exp", -60, time.Minute, false},
		{"nbf now", "nbf", 0, 0, true},
		{"nbf one second ahead", "nbf", 1, 0, false},
		{"nbf at the edge of the skew", "nbf", 60, time.Minute, true},
		{"nbf outside the skew", "nbf", 61, time.Minute, false},
		{"iat now", "iat", 0, 0, true},
		{"iat one second ahead", "iat", 1, 0, false},
		{"iat at the edge of the skew", "iat", 60, time.Minute, true},
		{"iat outside the skew", "iat", 61, time.Minute, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				payload := fmt.Sprintf(`{%q:%d}`, tt.claim, time.Now().Unix()+tt.offset)
				err := decodeWithClaims(t, payload, tt.skew)
				if tt.valid && err != nil {
					t.Errorf("Expected %s to be accepted, got: %v", payload, err)
				}
				if !tt.valid && !errors.Is(err, cryptojwt.ErrClaimsNotValid) {
					t.Errorf("Expected %s to be rejected for its claims, got: %v", payload, err)
				}
			})
		})
	}
}
