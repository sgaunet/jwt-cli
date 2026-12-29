package cmd

import (
	"github.com/sgaunet/jwt-cli/pkg/cryptojwt"
	"github.com/spf13/cobra"
)

func createHSEncodeCommand(_ /* alg */, use, short, long, example string, encoderWithOpts func([]byte, bool) cryptojwt.EncoderDecoder) *cobra.Command {
	cmd := &cobra.Command{
		Use:     use,
		Short:   short,
		Long:    long,
		Example: example,
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			payload := flagWithFallback(cmd, flagPayload, aliasPayload)
			allowWeakSecret, _ := cmd.Flags().GetBool(flagAllowWeakSecret)

			if payload == "" {
				//nolint:revive,staticcheck // User-facing error message with proper formatting
				return userErrorf(`Error: payload is required

The payload contains the claims (data) to be encoded in the JWT token.

Example usage:
  jwt-cli encode %s --secret-file secret.txt --payload '{"user":"alice","role":"admin"}'

Tip: Payload must be valid JSON. Common claims include 'sub' (subject), 'exp' (expiration), 'iat' (issued at).`, use)
			}

			secret, err := resolveHSSecret(cmd, use, false)
			if err != nil {
				return err
			}
			defer clear(secret)

			j := encoderWithOpts(secret, allowWeakSecret)
			t, err := j.Encode(payload)
			if err != nil {
				return userErrorf("encoding failed: %v", err)
			}
			outputToken(t)
			return nil
		},
	}
	registerHSEncodeFlags(cmd)
	return cmd
}

var encodeHS256Cmd = createHSEncodeCommand(
	"HS256",
	"hs256",
	"Encode JWT token using HS256 (HMAC-SHA256) algorithm",
	`Encode a JSON payload into a JWT token signed with HS256.

HS256 uses HMAC with SHA-256 for signing. It requires a shared secret
that must be kept confidential. The same secret is used for both
encoding and decoding.

Secret Requirements:
  HS256 requires a minimum of 32 bytes (256 bits) for the secret according
  to RFC 7518 Section 3.2. Use --allow-weak-secret flag to bypass validation
  for testing purposes only.`,
	`  # Encode a payload with the secret in a file (at least 32 bytes)
  jwt-cli encode hs256 --payload '{"user":"alice","role":"admin"}' --secret-file secret.txt

  # Read the secret from stdin
  printf '%s' "$SECRET" | jwt-cli encode hs256 --payload '{"user":"alice"}' --secret -

  # Read the secret from the environment
  JWT_CLI_SECRET="$SECRET" jwt-cli encode hs256 --payload '{"user":"alice"}'

  # Pass the secret inline (visible in ps and shell history)
  jwt-cli encode hs256 --payload '{"user":"alice"}' --secret 'my-32-byte-secret-key-for-hs256!'

  # Encode with expiration (Unix timestamp)
  jwt-cli encode hs256 --payload '{"user":"alice","exp":1893456000}' --secret-file secret.txt

  # Read the payload from a file
  jwt-cli encode hs256 --payload "$(cat payload.json)" --secret-file secret.txt

  # Store token in variable
  TOKEN=$(jwt-cli encode hs256 --payload '{"user":"alice"}' --secret-file secret.txt)`,
	cryptojwt.NewHS256EncoderWithOptions,
)

var encodeHS384Cmd = createHSEncodeCommand(
	"HS384",
	"hs384",
	"Encode JWT token using HS384 (HMAC-SHA384) algorithm",
	`Encode a JSON payload into a JWT token signed with HS384.

HS384 uses HMAC with SHA-384 for signing. It requires a shared secret
that must be kept confidential. The same secret is used for both
encoding and decoding.

Secret Requirements:
  HS384 requires a minimum of 48 bytes (384 bits) for the secret according
  to RFC 7518 Section 3.2. Use --allow-weak-secret flag to bypass validation
  for testing purposes only.`,
	`  # Encode a payload with the secret in a file (at least 48 bytes)
  jwt-cli encode hs384 --payload '{"user":"alice","role":"admin"}' --secret-file secret.txt

  # Read the secret from stdin
  printf '%s' "$SECRET" | jwt-cli encode hs384 --payload '{"user":"alice"}' --secret -

  # Read the secret from the environment
  JWT_CLI_SECRET="$SECRET" jwt-cli encode hs384 --payload '{"user":"alice"}'

  # Pass the secret inline (visible in ps and shell history)
  jwt-cli encode hs384 --payload '{"user":"alice"}' --secret 'my-48-byte-secret-key-for-hs384-authentication!!'

  # Encode with expiration (Unix timestamp)
  jwt-cli encode hs384 --payload '{"user":"alice","exp":1893456000}' --secret-file secret.txt

  # Read the payload from a file
  jwt-cli encode hs384 --payload "$(cat payload.json)" --secret-file secret.txt

  # Store token in variable
  TOKEN=$(jwt-cli encode hs384 --payload '{"user":"alice"}' --secret-file secret.txt)`,
	cryptojwt.NewHS384EncoderWithOptions,
)

var encodeHS512Cmd = createHSEncodeCommand(
	"HS512",
	"hs512",
	"Encode JWT token using HS512 (HMAC-SHA512) algorithm",
	`Encode a JSON payload into a JWT token signed with HS512.

HS512 uses HMAC with SHA-512 for signing. It requires a shared secret
that must be kept confidential. The same secret is used for both
encoding and decoding.

Secret Requirements:
  HS512 requires a minimum of 64 bytes (512 bits) for the secret according
  to RFC 7518 Section 3.2. Use --allow-weak-secret flag to bypass validation
  for testing purposes only.`,
	`  # Encode a payload with the secret in a file (at least 64 bytes)
  jwt-cli encode hs512 --payload '{"user":"alice","role":"admin"}' --secret-file secret.txt

  # Read the secret from stdin
  printf '%s' "$SECRET" | jwt-cli encode hs512 --payload '{"user":"alice"}' --secret -

  # Read the secret from the environment
  JWT_CLI_SECRET="$SECRET" jwt-cli encode hs512 --payload '{"user":"alice"}'

  # Pass the secret inline (visible in ps and shell history)
  jwt-cli encode hs512 --payload '{"user":"alice"}' --secret 'my-64-byte-secret-key-for-hs512-that-meets-minimum-requirement!!'

  # Encode with expiration (Unix timestamp)
  jwt-cli encode hs512 --payload '{"user":"alice","exp":1893456000}' --secret-file secret.txt

  # Read the payload from a file
  jwt-cli encode hs512 --payload "$(cat payload.json)" --secret-file secret.txt

  # Store token in variable
  TOKEN=$(jwt-cli encode hs512 --payload '{"user":"alice"}' --secret-file secret.txt)`,
	cryptojwt.NewHS512EncoderWithOptions,
)
