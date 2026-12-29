package cmd

import (
	"github.com/spf13/cobra"
)

// createPasetoDecodePublicCommand builds the "paseto decode public" command.
//
//nolint:funlen // Long help and guidance text dominate this function
func createPasetoDecodePublicCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   pasetoPurposePublic,
		Short: "Decode a PASETO public (asymmetric) token",
		Long: `Decode and verify a PASETO public token using its signing key pair.

Either the public key (recommended) or the private key may be supplied; when
both are given the public key is used, following asymmetric key practice.

Claims Validation:
  The token's signature is verified, but time-based claims are NOT validated by
  default: an expired token still decodes successfully. Pass --validate-claims
  to reject expired (exp) or not-yet-valid (nbf) tokens, and --clock-skew to
  allow tolerance for clock differences.`,
		Example: `  # Decode with the public key (recommended)
  jwt-cli paseto decode public --public-key paseto-v4-public.pem --token "$TOKEN"

  # Decode with the private key
  jwt-cli paseto decode public --private-key paseto-v4-private.pem --token "$TOKEN"

  # Decode a v3 public token (NIST P-384)
  jwt-cli paseto decode public --version v3 --public-key paseto-v3-public.pem --token "$TOKEN"

  # Reject the token if it has expired
  jwt-cli paseto decode public --public-key paseto-v4-public.pem --token "$TOKEN" --validate-claims

  # Same, tolerating five minutes of clock difference
  jwt-cli paseto decode public --public-key paseto-v4-public.pem --token "$TOKEN" --validate-claims --clock-skew 5m`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			privateKeyFile := flagWithFallback(cmd, flagPrivateKey, aliasPrivateKey)
			publicKeyFile := flagWithFallback(cmd, flagPublicKey, aliasPublicKey)
			token := flagWithFallback(cmd, flagToken, aliasToken)
			version, err := pasetoVersionFlag(cmd)
			if err != nil {
				return userError(err.Error())
			}
			validation, err := pasetoValidationOption(cmd)
			if err != nil {
				return userError(err.Error())
			}

			if token == "" {
				return userError(`token is required

Provide the PASETO token string to decode and verify.

Example usage:
  jwt-cli paseto decode public --public-key paseto-v4-public.pem --token "$TOKEN"

Tip: The token is the string produced by 'jwt-cli paseto encode public'.`)
			}
			if privateKeyFile == "" && publicKeyFile == "" {
				return userError(`key file is required

Provide either a public key file (recommended) or a private key file to verify the PASETO token.

Example usage with public key (recommended):
  jwt-cli paseto decode public --public-key paseto-v4-public.pem --token "$TOKEN"

Example usage with private key:
  jwt-cli paseto decode public --private-key paseto-v4-private.pem --token "$TOKEN"

Tip: The key must match the one used to encode the token.
     v2 and v4 use Ed25519 keys; v3 uses NIST P-384 keys.`)
			}

			decoder, err := newPublicCodec(version, privateKeyFile, publicKeyFile, validation)
			if err != nil {
				return userErrorf("decoding failed: %v", err)
			}

			decoded, err := decoder.DecodeWithFooter(token)
			if err != nil {
				return userErrorf("decoding failed: %v", err)
			}
			outputPasetoClaims(decoded)
			return nil
		},
	}
	registerPasetoDecodePublicFlags(cmd)
	return cmd
}

var pasetoDecodePublicCmd = createPasetoDecodePublicCommand()
