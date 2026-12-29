package cmd

import (
	"strings"

	"github.com/sgaunet/jwt-cli/pkg/cryptojwt"
	"github.com/spf13/cobra"
)

// asymmetricKeyVocab carries the key-type wording that distinguishes the ECDSA
// and RSA command help text. The commands are otherwise identical, so both
// families share the constructors below.
type asymmetricKeyVocab struct {
	// keyType names the algorithm family in prose, e.g. "ECDSA".
	keyType string
	// encodeKeyTip closes the encode "key required" error with family-specific advice.
	encodeKeyTip string
	// decodeKeyTip appends an extra line to the decode "key required" tip, or is
	// empty when the family has nothing to add.
	decodeKeyTip string
	// allowsWeakKeyOptOut reports whether the family's key size is a user choice.
	// RSA keys can be any modulus size, so the RS commands offer
	// --allow-weak-key; an ECDSA key size is fixed by the curve the algorithm
	// names, so the ES commands do not register the flag and reject it as unknown.
	allowsWeakKeyOptOut bool
}

// examplePrivateKey returns the private key file "genkeys <alg>" writes, for use
// in example commands.
func examplePrivateKey(alg string) string {
	return strings.ToUpper(alg) + "-private.pem"
}

// examplePublicKey returns the public key file "genkeys <alg>" writes, for use
// in example commands.
func examplePublicKey(alg string) string {
	return strings.ToUpper(alg) + "-public.pem"
}

// asymmetricKeyChoiceHelp is the help paragraph on which key a decode command
// verifies with.
const asymmetricKeyChoiceHelp = `

You can provide either the public key (recommended, since verifying does not
need the private one) or the private key. When both are given, the public key is
used.`

// asymmetricEncoderFunc builds an encoder from a private key file. allowWeakKey
// is meaningful only for RSA; the ECDSA commands adapt their constructors with
// ignoreWeakKeyEncoder.
type asymmetricEncoderFunc func(privateKeyFile string, allowWeakKey bool) cryptojwt.Encoder

// asymmetricDecoderFunc builds a decoder from a key file. allowWeakKey is
// meaningful only for RSA; see ignoreWeakKeyDecoder.
type asymmetricDecoderFunc func(
	keyFile string, validationOpts cryptojwt.ValidationOptions, allowWeakKey bool,
) cryptojwt.Decoder

// ignoreWeakKeyEncoder adapts an encoder constructor that has no weak-key
// opt-out to the shared asymmetricEncoderFunc signature. ECDSA key sizes are
// fixed by the curve the algorithm names, so the ES commands do not register
// --allow-weak-key at all; this adapter only discards the parameter the shared
// signature requires.
func ignoreWeakKeyEncoder(f func(string) cryptojwt.Encoder) asymmetricEncoderFunc {
	return func(privateKeyFile string, _ bool) cryptojwt.Encoder {
		return f(privateKeyFile)
	}
}

// ignoreWeakKeyDecoder adapts a decoder constructor that has no weak-key
// opt-out to the shared asymmetricDecoderFunc signature. See
// ignoreWeakKeyEncoder.
func ignoreWeakKeyDecoder(
	f func(string, cryptojwt.ValidationOptions) cryptojwt.Decoder,
) asymmetricDecoderFunc {
	return func(keyFile string, validationOpts cryptojwt.ValidationOptions, _ bool) cryptojwt.Decoder {
		return f(keyFile, validationOpts)
	}
}

// esKeyVocab describes the ECDSA (ES256/384/512) commands.
var esKeyVocab = asymmetricKeyVocab{
	keyType: "ECDSA",
	encodeKeyTip: `Tip: ECDSA provides strong security with smaller key sizes compared to RSA.
     ES256 uses P-256 curve, ES384 uses P-384, ES512 uses P-521.`,
	decodeKeyTip: `
     ES256 uses P-256 curve, ES384 uses P-384, ES512 uses P-521.`,
	allowsWeakKeyOptOut: false,
}

// rsKeyVocab describes the RSA (RS256/384/512) commands.
var rsKeyVocab = asymmetricKeyVocab{
	keyType: "RSA",
	encodeKeyTip: `Tip: Keep your private key secure and never share it. RSA keys must be at
     least 2048 bits; pass --allow-weak-key to accept 1024 or more for testing.`,
	decodeKeyTip:        "",
	allowsWeakKeyOptOut: true,
}

// createAsymmetricEncodeCommand builds an encode command for a private-key
// signing algorithm. HMAC encoding uses createHSEncodeCommand instead: its flag
// set (--secret, --allow-weak-secret) is genuinely different.
func createAsymmetricEncodeCommand(
	v asymmetricKeyVocab,
	use, short, long, example string,
	encoder asymmetricEncoderFunc,
) *cobra.Command {
	cmd := &cobra.Command{
		Use:     use,
		Short:   short,
		Long:    long,
		Example: example,
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			privateKeyFile := flagWithFallback(cmd, flagPrivateKey, aliasPrivateKey)
			payload := flagWithFallback(cmd, flagPayload, aliasPayload)
			allowWeakKey := weakKeyOptOut(cmd)

			if payload == "" {
				return userErrorf(`payload is required

The payload contains the claims (data) to be encoded in the JWT token.

Example usage:
  jwt-cli encode %s --private-key %s --payload '{"sub":"1234567890","name":"Alice"}'

Tip: Payload must be a JSON object. Common claims include 'sub' (subject), 'exp' (expiration), 'iat' (issued at).`,
					use, examplePrivateKey(use))
			}
			if privateKeyFile == "" {
				return userErrorf(`private key file is required

Provide the path to your %s private key file in PEM format for signing the JWT token.

Example usage:
  jwt-cli encode %s --private-key %s --payload '{"sub":"1234567890","name":"Alice"}'

Generate keys with:
  jwt-cli genkeys %s

%s`, v.keyType, use, examplePrivateKey(use), use, v.encodeKeyTip)
			}

			j := encoder(privateKeyFile, allowWeakKey)
			t, err := j.Encode(payload)
			if err != nil {
				return userErrorf("encoding failed: %v", err)
			}
			outputToken(t)
			return nil
		},
	}
	registerAsymmetricEncodeFlags(cmd, v)
	return cmd
}

// createAsymmetricDecodeCommand builds a decode command for a key-pair
// algorithm. The public key takes precedence when both keys are supplied,
// following asymmetric key practice.
//
//nolint:funlen // Long user-facing guidance text dominates this function
func createAsymmetricDecodeCommand(
	v asymmetricKeyVocab,
	use, short, long, example string,
	pubKeyDecoderWithValidation, privKeyDecoderWithValidation asymmetricDecoderFunc,
) *cobra.Command {
	cmd := &cobra.Command{
		Use:     use,
		Short:   short,
		Long:    long + asymmetricKeyChoiceHelp + jwtClaimsHelp,
		Example: example,
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			privateKeyFile := flagWithFallback(cmd, flagPrivateKey, aliasPrivateKey)
			publicKeyFile := flagWithFallback(cmd, flagPublicKey, aliasPublicKey)
			token := flagWithFallback(cmd, flagToken, aliasToken)
			validateClaims, _ := cmd.Flags().GetBool(flagValidateClaims)
			allowWeakKey := weakKeyOptOut(cmd)
			clockSkew, skewErr := clockSkewFlag(cmd)
			if skewErr != nil {
				return userError(skewErr.Error())
			}

			if token == "" {
				return userErrorf(`token is required

Provide the JWT token string to decode and verify.

Example usage:
  jwt-cli decode %s --token "eyJhbGci..." --public-key %s
  jwt-cli decode %s --token "$TOKEN" --public-key %s

Tip: The token is the three-part string (header.payload.signature) produced by the encode command.`,
					use, examplePublicKey(use), use, examplePublicKey(use))
			}
			if privateKeyFile == "" && publicKeyFile == "" {
				return userErrorf(`key file is required

Provide either a public key file (recommended) or private key file in PEM format to verify the JWT token.

Example usage with public key (recommended):
  jwt-cli decode %s --token "eyJhbGci..." --public-key %s

Example usage with private key:
  jwt-cli decode %s --token "eyJhbGci..." --private-key %s

Tip: Use the public key for verification to follow asymmetric cryptography best practices.
     The key must match the one used to encode the token.%s`,
					use, examplePublicKey(use), use, examplePrivateKey(use), v.decodeKeyTip)
			}

			validationOpts := cryptojwt.ValidationOptions{
				ValidateClaims: validateClaims,
				ClockSkew:      clockSkew,
			}

			var j cryptojwt.Decoder
			if publicKeyFile != "" {
				j = pubKeyDecoderWithValidation(publicKeyFile, validationOpts, allowWeakKey)
			} else {
				j = privKeyDecoderWithValidation(privateKeyFile, validationOpts, allowWeakKey)
			}

			claims, err := j.Decode(token)
			if err != nil {
				return userErrorf("decoding failed: %v", err)
			}
			outputClaims(claims)
			return nil
		},
	}
	registerAsymmetricDecodeFlags(cmd, v)
	return cmd
}
