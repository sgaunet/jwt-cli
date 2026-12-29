package cryptojwt_test

import (
	"errors"
	"regexp"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/sgaunet/jwt-cli/pkg/cryptojwt"
)

// zeroExpTestSecret is long enough for HS256's RFC 7518 minimum.
const zeroExpTestSecret = "zero-exp-test-secret-key-hs256-32"

// expiredMessage is how golang-jwt words an expired token, ending with how long
// ago it expired, such as "token is expired by 17h4m2s".
var expiredMessage = regexp.MustCompile(
	`failed to parse token: token has invalid claims: token is expired by [0-9hms]+$`)

// TestZeroExpiryIsExpired pins that an exp of exactly 0 is enforced.
//
// Before v5.4.0, golang-jwt's MapClaims read a numeric claim of 0 as absent, so
// a token that expired in 1970 passed ValidateClaims. PASETO rejects the same
// payload, and both decode paths are documented to share one exp rule.
func TestZeroExpiryIsExpired(t *testing.T) {
	tests := []struct {
		name        string
		payload     string
		opts        cryptojwt.ValidationOptions
		expectError bool
	}{
		{
			name:        "exp of zero is expired",
			payload:     `{"user":"alice","exp":0}`,
			opts:        cryptojwt.ValidationOptions{ValidateClaims: true},
			expectError: true,
		},
		{
			name:        "exp of 0.0 is expired",
			payload:     `{"user":"alice","exp":0.0}`,
			opts:        cryptojwt.ValidationOptions{ValidateClaims: true},
			expectError: true,
		},
		{
			name:        "an ordinary clock skew does not rescue it",
			payload:     `{"user":"alice","exp":0}`,
			opts:        cryptojwt.ValidationOptions{ValidateClaims: true, ClockSkew: time.Hour},
			expectError: true,
		},
		{
			// The skew applies to 0 as it does to any other instant.
			name:    "a skew reaching back past 1970 does",
			payload: `{"user":"alice","exp":0}`,
			opts:    cryptojwt.ValidationOptions{ValidateClaims: true, ClockSkew: 200 * 365 * 24 * time.Hour},
		},
		{
			name:    "accepted when validation is off",
			payload: `{"user":"alice","exp":0}`,
		},
		{
			name:    "absent exp is still not enforced",
			payload: `{"user":"alice"}`,
			opts:    cryptojwt.ValidationOptions{ValidateClaims: true},
		},
		{
			// 1970 is in the past, so this claim is satisfied rather than ignored.
			name:    "nbf of zero is satisfied",
			payload: `{"user":"alice","nbf":0}`,
			opts:    cryptojwt.ValidationOptions{ValidateClaims: true},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			token, err := cryptojwt.NewHS256EncoderWithOptions([]byte(zeroExpTestSecret), false).Encode(tt.payload)
			if err != nil {
				t.Fatalf("Failed to encode: %v", err)
			}

			claims, err := cryptojwt.NewHS256DecoderWithValidation(
				[]byte(zeroExpTestSecret), false, tt.opts).Decode(token)

			if !tt.expectError {
				if err != nil {
					t.Fatalf("Expected the token to be accepted, got: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("Expected the token to be rejected, got claims: %s", claims)
			}
			// Indistinguishable from any other expired token, for callers and
			// for anyone reading the message.
			for _, sentinel := range []error{
				cryptojwt.ErrInvalidToken, jwt.ErrTokenInvalidClaims, jwt.ErrTokenExpired,
			} {
				if !errors.Is(err, sentinel) {
					t.Errorf("Expected %q to be wrapped, got: %v", sentinel, err)
				}
			}
			if !expiredMessage.MatchString(err.Error()) {
				t.Errorf("Expected the usual expiry message, got: %v", err)
			}
		})
	}
}

// TestSignatureFailureOutranksZeroExpiry pins that the claims of a token whose
// signature did not verify are never reported on.
func TestSignatureFailureOutranksZeroExpiry(t *testing.T) {
	token, err := cryptojwt.NewHS256EncoderWithOptions(
		[]byte(zeroExpTestSecret), false).Encode(`{"user":"alice","exp":0}`)
	if err != nil {
		t.Fatalf("Failed to encode: %v", err)
	}

	_, err = cryptojwt.NewHS256DecoderWithValidation(
		[]byte("a-completely-different-secret-32"), false,
		cryptojwt.ValidationOptions{ValidateClaims: true}).Decode(token)
	if !errors.Is(err, jwt.ErrSignatureInvalid) {
		t.Errorf("Expected the signature failure to be reported, got: %v", err)
	}
	if errors.Is(err, jwt.ErrTokenExpired) {
		t.Error("A signature failure must not be reported as an expired token")
	}
}
