// Package cryptojwt provides JWT encoding and decoding with multiple signing algorithms.
//
// Supported algorithms:
//   - HMAC: HS256, HS384, HS512 (symmetric keys using shared secrets)
//   - RSA: RS256, RS384, RS512 (asymmetric keys using RSA key pairs)
//   - ECDSA: ES256, ES384, ES512 (asymmetric keys using elliptic curve key pairs)
//
// # Security Considerations
//
// Algorithm Validation: All decoders pin the accepted signing algorithm with
// jwt.WithValidMethods, so a token is rejected unless its "alg" header matches
// the exact algorithm the decoder was created for. An HS256 decoder therefore
// rejects an HS384 token even when the shared secret would verify its signature.
// Never use jwt.ParseWithClaims without proper algorithm validation.
//
// Key Strength: HMAC secrets should be at least 256 bits (32 bytes) for HS256.
// Use strong, randomly generated secrets. Enable validation with the
// allowWeakSecret parameter set to false to enforce strong secrets. RSA keys
// must have a modulus of at least 2048 bits; the allowWeakKey parameter lowers
// that floor to the 1024 bits Go's crypto/rsa itself requires, for testing only.
//
// Claims Validation: Always validate standard JWT claims (exp, nbf, iat) in
// production. The decoder provides parsed claims but does not validate
// time-based claims unless ValidationOptions.ValidateClaims is set, in which
// case exp, nbf and iat are all enforced.
//
// Key Management: For RSA and ECDSA algorithms, protect private keys with
// appropriate file permissions and never commit them to version control.
//
// # Errors
//
// Failures are reported through the sentinel errors ErrInvalidPayload,
// ErrInvalidToken, ErrClaimsNotValid, ErrInvalidKey, ErrWeakSecret, ErrWeakKey,
// ErrUnsupportedAlgorithm and ErrClaimOutOfRange. Use errors.Is to test for
// them. Each error also wraps the underlying cause, so errors.Is against
// os.ErrNotExist or the jwt package's own errors keeps working on the same value.
//
// # Constructor names
//
// The names differ between the families for historical reasons, and are kept
// because they are public API. To set every option, use the HMAC constructors
// ending in WithValidation, which take allowWeakSecret before the
// ValidationOptions, and the RSA decoders ending in AndOptions, which take
// allowWeakKey after them.
//
// # Usage Examples
//
// See the package examples, which are compiled and run by the tests: one for a
// shared HMAC secret, and one each for an RSA and an ECDSA key pair.
package cryptojwt

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// Sentinel errors returned by this package. Use errors.Is to test for them.
var (
	// ErrInvalidPayload indicates the payload is not a JSON object: either it is
	// not JSON at all, or it is some other JSON value such as an array.
	ErrInvalidPayload = errors.New("payload is not a valid JSON object")
	// ErrInvalidToken indicates the token was rejected: it is malformed, its
	// signature could not be verified with the supplied key and pinned
	// algorithm, or claims validation refused it. ErrClaimsNotValid tells the
	// last case apart.
	ErrInvalidToken = errors.New("invalid token")
	// ErrClaimsNotValid indicates a token whose signature verified but whose
	// claims were rejected by ValidationOptions.ValidateClaims. An error that
	// matches it also matches ErrInvalidToken, and the golang-jwt error naming
	// the rule that failed, such as jwt.ErrTokenExpired.
	ErrClaimsNotValid = errors.New("claims validation failed")
	// ErrInvalidKey indicates the key could not be read or parsed, or is of the
	// wrong type for the chosen algorithm.
	ErrInvalidKey = errors.New("invalid key")
	// ErrWeakSecret indicates an HMAC secret shorter than RFC 7518 requires for
	// the chosen algorithm.
	ErrWeakSecret = errors.New("weak secret")
	// ErrWeakKey indicates an RSA key whose modulus is below the minimum bit
	// length this package accepts.
	ErrWeakKey = errors.New("weak key")
	// ErrUnsupportedAlgorithm indicates a signing method this package does not
	// handle.
	ErrUnsupportedAlgorithm = errors.New("unsupported algorithm")
	// ErrClaimOutOfRange indicates a numeric time claim (exp, nbf or iat) outside
	// the years 1 to 9999.
	ErrClaimOutOfRange = errors.New("claim out of range")
)

// ValidationOptions configures JWT claims validation behavior.
type ValidationOptions struct {
	// ValidateClaims enables validation of time-based JWT claims (exp, nbf, iat).
	// When false, tokens are accepted regardless of expiration or timing claims.
	// A claim that is absent is never enforced, and iat is rejected only when it
	// lies in the future: a token issued in the past is always accepted.
	ValidateClaims bool
	// ClockSkew allows tolerance for clock differences between systems.
	// Applied to exp, nbf and iat validation. Default is 0 (no tolerance).
	// A negative value tightens the window instead of widening it; the jwt-cli
	// decode commands refuse one.
	ClockSkew time.Duration
}

// Encoder is the interface for encoding JWT tokens.
type Encoder interface {
	Encode(payload string) (string, error)
}

// Decoder is the interface for decoding JWT tokens.
type Decoder interface {
	Decode(token string) (string, error)
}

// EncoderDecoder is the interface for encoding and decoding JWT tokens.
type EncoderDecoder interface {
	Encoder
	Decoder
}

type encoder struct {
}

type decoder struct {
	validationOpts ValidationOptions
}

func (e *encoder) EncodeJWT(secret any, signingMethod jwt.SigningMethod, payload string) (string, error) {
	claims := jwt.MapClaims{}
	err := json.Unmarshal([]byte(payload), &claims)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrInvalidPayload, err)
	}
	// A literal "null" unmarshals into a nil map without error, so it needs its
	// own rejection: signing it would produce a token whose payload segment is
	// the four bytes "null" rather than the JSON object RFC 7519 section 4
	// requires, and which decodes back as {}.
	if claims == nil {
		return "", fmt.Errorf("%w: got null", ErrInvalidPayload)
	}
	// Create token
	token := jwt.NewWithClaims(signingMethod, claims)
	// Generate encoded token and send it as response.
	t, err := token.SignedString(secret)
	if err != nil {
		return "", fmt.Errorf("%w: failed to sign token: %w", ErrInvalidKey, err)
	}
	return t, nil
}

// DecodeJWT parses and verifies a token, pinning the accepted signing algorithm
// to signingMethod so the untrusted "alg" header cannot select a different one.
func (d *decoder) DecodeJWT(secret any, signingMethod jwt.SigningMethod, token string) (string, error) {
	claims := jwt.MapClaims{}

	// Pin the expected algorithm: the parser rejects any token whose "alg" header
	// differs from the algorithm this decoder was created for.
	validMethods := jwt.WithValidMethods([]string{signingMethod.Alg()})

	// Configure parser based on validation options
	var parser *jwt.Parser
	if d.validationOpts.ValidateClaims {
		// Enable claims validation with optional clock skew.
		//
		// WithIssuedAt turns on the iat rule, which golang-jwt leaves off by
		// default: without it a token dated in the future is accepted even
		// though ValidateClaims covers exp, nbf and iat. WithLeeway applies to
		// iat as well, so ClockSkew still absorbs an issuer whose clock runs
		// ahead.
		parser = jwt.NewParser(
			validMethods,
			jwt.WithLeeway(d.validationOpts.ClockSkew),
			jwt.WithIssuedAt(),
		)
	} else {
		// Disable claims validation for backward compatibility
		parser = jwt.NewParser(
			validMethods,
			jwt.WithoutClaimsValidation(),
		)
	}

	_, err := parser.ParseWithClaims(token, claims, func(_ *jwt.Token) (any, error) {
		return secret, nil
	})
	if rangeErr := d.checkTimeClaimRange(claims, err); rangeErr != nil {
		return "", &claimsError{rangeErr}
	}
	if err == nil {
		err = d.checkZeroExpiry(claims)
	}
	if err != nil {
		wrapped := fmt.Errorf("%w: failed to parse token: %w", ErrInvalidToken, err)
		// golang-jwt validates claims only once the signature has verified, so
		// this sentinel means the claims alone were at fault.
		if errors.Is(err, jwt.ErrTokenInvalidClaims) {
			return "", &claimsError{wrapped}
		}
		return "", wrapped
	}
	res, err := json.MarshalIndent(claims, "", "  ")
	if err != nil {
		return "", fmt.Errorf("failed to marshal claims: %w", err)
	}
	return string(res), nil
}
