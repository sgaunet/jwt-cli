package cryptojwt

import (
	"errors"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/sgaunet/jwt-cli/internal/claimtime"
)

// timeClaims are the claims golang-jwt's validator reads as numeric dates.
var timeClaims = []string{"exp", "nbf", "iat"}

// claimsError marks the rejection of a correctly signed token as a claims
// failure, adding ErrClaimsNotValid to what err already matches.
//
// It is a type rather than one more %w because the message is part of what
// users and scripts see, and wrapping would have to spell the sentinel out in it.
type claimsError struct {
	err error
}

// Error returns the message of the underlying error, unchanged.
func (e *claimsError) Error() string {
	return e.err.Error()
}

// Unwrap makes both the sentinel and the underlying error matchable.
func (e *claimsError) Unwrap() []error {
	return []error{ErrClaimsNotValid, e.err}
}

// checkTimeClaimRange rejects a token carrying a numeric time claim outside the
// range claimtime accepts, once its claims are known to be trustworthy.
//
// parseErr is the error ParseWithClaims returned, and decides whether looking at
// claims is sound at all. golang-jwt verifies the signature before it validates
// claims, so the map holds cryptographically sound data in exactly two cases:
// the parse succeeded, or it failed on claims validation. Any other failure -
// an invalid signature above all - must be reported as itself, not as a
// malformed claim.
//
// Both of those cases matter, because the direction the wrap lands in is
// arbitrary: an out-of-range exp reads as long past and the token is rejected as
// expired, while an out-of-range nbf reads the same way and the token is
// *accepted*. Checking only the failure path would catch the first and miss the
// second.
//
// Nothing is checked unless claims validation was asked for: the default mode
// exists so that any token can be inspected, however nonsensical its claims.
func (d *decoder) checkTimeClaimRange(claims jwt.MapClaims, parseErr error) error {
	if !d.validationOpts.ValidateClaims {
		return nil
	}
	if parseErr != nil && !errors.Is(parseErr, jwt.ErrTokenInvalidClaims) {
		return nil
	}
	if rangeErr := outOfRangeTimeClaim(claims); rangeErr != nil {
		return fmt.Errorf("%w: %w", ErrInvalidToken, rangeErr)
	}
	return nil
}

// checkZeroExpiry rejects a token whose exp is present and exactly 0, which
// golang-jwt's MapClaims reads as an absent claim and therefore never enforces.
//
// Only exp needs this. An nbf or iat of 0 lies in the past, so enforcing it and
// ignoring it give the same answer.
//
// It must be called only once the parse has succeeded, so that the claims are
// known to be signed and no other failure is hidden. The error wraps what
// golang-jwt reports for any other expired token, so callers see no difference.
func (d *decoder) checkZeroExpiry(claims jwt.MapClaims) error {
	if !d.validationOpts.ValidateClaims {
		return nil
	}
	if seconds, ok := claims["exp"].(float64); !ok || seconds != 0 {
		return nil
	}
	if time.Now().Before(time.Unix(0, 0).Add(d.validationOpts.ClockSkew)) {
		return nil
	}
	return fmt.Errorf("%w: %w", jwt.ErrTokenInvalidClaims, jwt.ErrTokenExpired)
}

// outOfRangeTimeClaim reports the first time claim holding a numeric value
// outside the range claimtime accepts, the years 1 to 9999.
//
// golang-jwt converts a claim's float64 to int64 with no range check, so an exp
// of 9223372036854775807 wraps to a far-past instant and the token is reported
// as *expired* - the wrong diagnosis for what is really a malformed claim.
func outOfRangeTimeClaim(claims jwt.MapClaims) error {
	for _, claim := range timeClaims {
		seconds, ok := claims[claim].(float64)
		if ok && !claimtime.InRange(seconds) {
			return fmt.Errorf("%w: %q is %g, outside %d..%d",
				ErrClaimOutOfRange, claim, seconds,
				claimtime.MinSeconds, claimtime.MaxSeconds)
		}
	}
	return nil
}
