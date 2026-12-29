package cmd

import (
	"bytes"
	"io"
	"os"

	"github.com/sgaunet/jwt-cli/internal/keyfile"
	"github.com/spf13/cobra"
)

// trimSingleNewline removes at most one trailing LF or CRLF sequence.
func trimSingleNewline(data []byte) []byte {
	data = bytes.TrimSuffix(data, []byte("\n"))
	return bytes.TrimSuffix(data, []byte("\r"))
}

// readBoundedStdin reads from cmd's stdin under keyfile.MaxSize.
func readBoundedStdin(cmd *cobra.Command) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(cmd.InOrStdin(), keyfile.MaxSize+1))
	if err != nil {
		return nil, userErrorf("failed to read secret from stdin: %v", err)
	}
	if len(data) > keyfile.MaxSize {
		return nil, userErrorf("failed to read secret from stdin: %v: stdin exceeds %d bytes", keyfile.ErrTooLarge, keyfile.MaxSize)
	}
	return trimSingleNewline(data), nil
}

// missingHSSecretError builds the user-facing error when no HMAC secret was supplied.
func missingHSSecretError(use string, forDecode bool) error {
	if forDecode {
		//nolint:revive,staticcheck // User-facing error message with proper formatting
		return userErrorf(`Error: secret is required

The secret is used to verify the JWT token signature. It must match the secret used for encoding.

Example usage:
  jwt-cli decode %s --token "eyJhbGci..." --secret-file secret.txt
  printf '%%s' "$SECRET" | jwt-cli decode %s --token "eyJhbGci..." --secret -
  JWT_CLI_SECRET="$SECRET" jwt-cli decode %s --token "eyJhbGci..."
  jwt-cli decode %s --token "eyJhbGci..." --secret "your-secret-key"

Tip: Use the same secret that was used to encode the token.
     HS256 requires at least 32 bytes, HS384 requires 48 bytes, HS512 requires 64 bytes.`, use, use, use, use)
	}

	//nolint:revive,staticcheck // User-facing error message with proper formatting
	return userErrorf(`Error: secret is required

The secret is used to sign and verify HMAC-based JWT tokens. It must be kept confidential.

Example usage:
  jwt-cli encode %s --secret-file secret.txt --payload '{"user":"alice","role":"admin"}'
  printf '%%s' "$SECRET" | jwt-cli encode %s --secret - --payload '{"user":"alice","role":"admin"}'
  JWT_CLI_SECRET="$SECRET" jwt-cli encode %s --payload '{"user":"alice","role":"admin"}'
  jwt-cli encode %s --secret "your-secret-key" --payload '{"user":"alice","role":"admin"}'

Tip: Use a strong secret. HS256 requires at least 32 bytes, HS384 requires 48 bytes, HS512 requires 64 bytes.
     Use --allow-weak-secret flag only for testing purposes.`, use, use, use, use)
}

// resolveHSSecret loads the HMAC secret from --secret-file, stdin (--secret -),
// --secret, or the JWT_CLI_SECRET environment variable.
func resolveHSSecret(cmd *cobra.Command, use string, forDecode bool) ([]byte, error) {
	secret := flagWithFallback(cmd, flagSecret, aliasSecret)
	secretFile, _ := cmd.Flags().GetString(flagSecretFile)
	secretChanged := cmd.Flags().Changed(flagSecret) || cmd.Flags().Changed(aliasSecret)
	secretFileChanged := cmd.Flags().Changed(flagSecretFile)

	if (secret != "" || secretChanged) && (secretFile != "" || secretFileChanged) {
		return nil, userError("Error: --secret and --secret-file are mutually exclusive; specify only one secret source")
	}

	if secretFileChanged {
		if secretFile == "" {
			return nil, missingHSSecretError(use, forDecode)
		}
		data, err := keyfile.Read(secretFile)
		if err != nil {
			return nil, userErrorf("failed to read secret file: %v", err)
		}
		data = trimSingleNewline(data)
		if len(data) == 0 {
			return nil, missingHSSecretError(use, forDecode)
		}
		return data, nil
	}

	if secret == "-" {
		data, err := readBoundedStdin(cmd)
		if err != nil {
			return nil, err
		}
		if len(data) == 0 {
			return nil, missingHSSecretError(use, forDecode)
		}
		return data, nil
	}

	if secret != "" {
		return []byte(secret), nil
	}

	if !secretChanged {
		if envVal := os.Getenv(envHSSecret); envVal != "" {
			return []byte(envVal), nil
		}
	}

	return nil, missingHSSecretError(use, forDecode)
}
