package cmd

import (
	"github.com/sgaunet/jwt-cli/pkg/cryptojwt"
	"github.com/spf13/cobra"
)

func createHSDecodeCommand(_ /* alg */, use, short, long, example string, decoderWithValidation func([]byte, bool, cryptojwt.ValidationOptions) cryptojwt.EncoderDecoder) *cobra.Command {
	cmd := &cobra.Command{
		Use:     use,
		Short:   short,
		Long:    long,
		Example: example,
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			token := flagWithFallback(cmd, flagToken, aliasToken)
			allowWeakSecret, _ := cmd.Flags().GetBool(flagAllowWeakSecret)
			validateClaims, _ := cmd.Flags().GetBool(flagValidateClaims)
			clockSkew, err := clockSkewFlag(cmd)
			if err != nil {
				return userError(err.Error())
			}

			if token == "" {
				//nolint:revive,staticcheck // User-facing error message with proper formatting
				return userErrorf(`Error: token is required

Provide the JWT token string to decode and verify.

Example usage:
  jwt-cli decode %s --token "eyJhbGci..." --secret-file secret.txt
  jwt-cli decode %s --token "$TOKEN" --secret-file secret.txt

Tip: The token is the three-part string (header.payload.signature) produced by the encode command.`, use, use)
			}

			secret, err := resolveHSSecret(cmd, use, true)
			if err != nil {
				return err
			}
			defer clear(secret)

			validationOpts := cryptojwt.ValidationOptions{
				ValidateClaims: validateClaims,
				ClockSkew:      clockSkew,
			}

			j := decoderWithValidation(secret, allowWeakSecret, validationOpts)
			claims, err := j.Decode(token)
			if err != nil {
				return userErrorf("decoding failed: %v", err)
			}
			outputClaims(claims)
			return nil
		},
	}
	registerHSDecodeFlags(cmd)
	return cmd
}

var decodeHS256Cmd = createHSDecodeCommand(
	"HS256",
	"hs256",
	"Decode JWT token using HS256 (HMAC-SHA256) algorithm",
	`Decode and verify a JWT token signed with HS256.

HS256 uses HMAC with SHA-256 for verification. The same secret used
to encode the token must be provided to verify and decode it.

Secret Requirements:
  HS256 requires a minimum of 32 bytes (256 bits) for the secret according
  to RFC 7518 Section 3.2. Use --allow-weak-secret flag to bypass validation
  for testing purposes only.

Claims Validation:
  By default, time-based claims (exp, nbf, iat) are not validated for backward
  compatibility. Use --validate-claims to enable validation and reject expired
  or not-yet-valid tokens. Use --clock-skew to allow tolerance for clock differences.`,
	`  # Decode a token with the secret in a file
  jwt-cli decode hs256 --token "$TOKEN" --secret-file secret.txt

  # Read the secret from stdin
  printf '%s' "$SECRET" | jwt-cli decode hs256 --token "$TOKEN" --secret -

  # Read the secret from the environment
  JWT_CLI_SECRET="$SECRET" jwt-cli decode hs256 --token "$TOKEN"

  # Pass the secret inline (visible in ps and shell history)
  jwt-cli decode hs256 --token "$TOKEN" --secret 'my-32-byte-secret-key-for-hs256!'

  # Decode with claims validation (reject expired tokens)
  jwt-cli decode hs256 --token "$TOKEN" --secret-file secret.txt --validate-claims

  # Decode with claims validation and 5-minute clock skew tolerance
  jwt-cli decode hs256 --token "$TOKEN" --secret-file secret.txt --validate-claims --clock-skew 5m

  # Decode and extract specific field with jq
  jwt-cli decode hs256 --token "$TOKEN" --secret-file secret.txt | jq -r '.user'`,
	cryptojwt.NewHS256DecoderWithValidation,
)

var decodeHS384Cmd = createHSDecodeCommand(
	"HS384",
	"hs384",
	"Decode JWT token using HS384 (HMAC-SHA384) algorithm",
	`Decode and verify a JWT token signed with HS384.

HS384 uses HMAC with SHA-384 for verification. The same secret used
to encode the token must be provided to verify and decode it.

Secret Requirements:
  HS384 requires a minimum of 48 bytes (384 bits) for the secret according
  to RFC 7518 Section 3.2. Use --allow-weak-secret flag to bypass validation
  for testing purposes only.

Claims Validation:
  By default, time-based claims (exp, nbf, iat) are not validated. Use
  --validate-claims to enable validation and reject expired tokens.`,
	`  # Decode a token with the secret in a file
  jwt-cli decode hs384 --token "$TOKEN" --secret-file secret.txt

  # Read the secret from stdin
  printf '%s' "$SECRET" | jwt-cli decode hs384 --token "$TOKEN" --secret -

  # Read the secret from the environment
  JWT_CLI_SECRET="$SECRET" jwt-cli decode hs384 --token "$TOKEN"

  # Pass the secret inline (visible in ps and shell history)
  jwt-cli decode hs384 --token "$TOKEN" --secret 'my-48-byte-secret-key-for-hs384-authentication!!'

  # Decode with claims validation (reject expired tokens)
  jwt-cli decode hs384 --token "$TOKEN" --secret-file secret.txt --validate-claims

  # Decode with claims validation and 5-minute clock skew tolerance
  jwt-cli decode hs384 --token "$TOKEN" --secret-file secret.txt --validate-claims --clock-skew 5m

  # Decode and extract specific field with jq
  jwt-cli decode hs384 --token "$TOKEN" --secret-file secret.txt | jq -r '.user'`,
	cryptojwt.NewHS384DecoderWithValidation,
)

var decodeHS512Cmd = createHSDecodeCommand(
	"HS512",
	"hs512",
	"Decode JWT token using HS512 (HMAC-SHA512) algorithm",
	`Decode and verify a JWT token signed with HS512.

HS512 uses HMAC with SHA-512 for verification. The same secret used
to encode the token must be provided to verify and decode it.

Secret Requirements:
  HS512 requires a minimum of 64 bytes (512 bits) for the secret according
  to RFC 7518 Section 3.2. Use --allow-weak-secret flag to bypass validation
  for testing purposes only.

Claims Validation:
  By default, time-based claims (exp, nbf, iat) are not validated. Use
  --validate-claims to enable validation and reject expired tokens.`,
	`  # Decode a token with the secret in a file
  jwt-cli decode hs512 --token "$TOKEN" --secret-file secret.txt

  # Read the secret from stdin
  printf '%s' "$SECRET" | jwt-cli decode hs512 --token "$TOKEN" --secret -

  # Read the secret from the environment
  JWT_CLI_SECRET="$SECRET" jwt-cli decode hs512 --token "$TOKEN"

  # Pass the secret inline (visible in ps and shell history)
  jwt-cli decode hs512 --token "$TOKEN" --secret 'my-64-byte-secret-key-for-hs512-that-meets-minimum-requirement!!'

  # Decode with claims validation (reject expired tokens)
  jwt-cli decode hs512 --token "$TOKEN" --secret-file secret.txt --validate-claims

  # Decode with claims validation and 5-minute clock skew tolerance
  jwt-cli decode hs512 --token "$TOKEN" --secret-file secret.txt --validate-claims --clock-skew 5m

  # Decode and extract specific field with jq
  jwt-cli decode hs512 --token "$TOKEN" --secret-file secret.txt | jq -r '.user'`,
	cryptojwt.NewHS512DecoderWithValidation,
)
