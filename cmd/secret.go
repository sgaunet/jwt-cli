package cmd

import (
	"bytes"
	"io"
	"os"

	"github.com/sgaunet/jwt-cli/internal/keyfile"
	"github.com/spf13/cobra"
)

// trimSingleNewline removes at most one trailing LF or CRLF sequence.
//
// A CR is only part of a newline when an LF follows it. On its own it is key
// material - a random binary secret may well end in 0x0D - so it is kept.
func trimSingleNewline(data []byte) []byte {
	if rest, ok := bytes.CutSuffix(data, []byte("\n")); ok {
		return bytes.TrimSuffix(rest, []byte("\r"))
	}
	return data
}

// readSecretFile reads path under keyfile.MaxSize. An empty path yields no data
// rather than an error, so the caller reports it as a missing secret. noun names
// what is being read in the error message.
func readSecretFile(path, noun string) ([]byte, error) {
	if path == "" {
		return nil, nil
	}
	data, err := keyfile.Read(path)
	if err != nil {
		return nil, userErrorf("failed to read %s file: %v", noun, err)
	}
	return trimSingleNewline(data), nil
}

// readBoundedStdin reads from cmd's stdin under keyfile.MaxSize. noun names what
// is being read in the error message.
func readBoundedStdin(cmd *cobra.Command, noun string) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(cmd.InOrStdin(), keyfile.MaxSize+1))
	if err != nil {
		return nil, userErrorf("failed to read %s from stdin: %v", noun, err)
	}
	if len(data) > keyfile.MaxSize {
		return nil, userErrorf("failed to read %s from stdin: %v: stdin exceeds %d bytes", noun, keyfile.ErrTooLarge, keyfile.MaxSize)
	}
	return trimSingleNewline(data), nil
}

// keyInput names the places a command family accepts its symmetric key from.
type keyInput struct {
	valueFlag  string // holds the key itself, or "-" for stdin
	valueAlias string // deprecated alias of valueFlag; empty when it has none
	fileFlag   string // holds the path of a file containing the key
	envVar     string // read only when no flag is given
	noun       string // what error messages call the key
}

var (
	hsSecretInput = keyInput{
		valueFlag:  flagSecret,
		valueAlias: aliasSecret,
		fileFlag:   flagSecretFile,
		envVar:     envHSSecret,
		noun:       "secret",
	}
	pasetoKeyInput = keyInput{
		valueFlag: flagKey,
		fileFlag:  flagKeyFile,
		envVar:    envPasetoKey,
		noun:      "key",
	}
)

// resolve loads the key from the file flag, stdin (value flag "-"), the value
// flag, or the environment variable. No data and a nil error mean that none was
// supplied, which the caller reports with usage examples of its own.
//
// The source is chosen by which flag was given, not by which value is non-empty:
// an explicitly empty flag, typically an unset shell variable, yields no data
// rather than a fallback to the environment.
//
// It may block on stdin, so call it after every check that does not need the
// key: a command that is going to fail anyway must not wait for input first.
func (in keyInput) resolve(cmd *cobra.Command) ([]byte, error) {
	flags := cmd.Flags()
	valueChanged := flags.Changed(in.valueFlag) || flags.Changed(in.valueAlias)
	fileChanged := flags.Changed(in.fileFlag)

	if valueChanged && fileChanged {
		return nil, userErrorf("Error: --%s and --%s are mutually exclusive; specify only one %s source",
			in.valueFlag, in.fileFlag, in.noun)
	}

	value := flagWithFallback(cmd, in.valueFlag, in.valueAlias)
	switch {
	case fileChanged:
		path, _ := flags.GetString(in.fileFlag)
		return readSecretFile(path, in.noun)
	case value == "-":
		return readBoundedStdin(cmd, in.noun)
	case valueChanged:
		return []byte(value), nil
	default:
		return []byte(os.Getenv(in.envVar)), nil
	}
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
// --secret, or the JWT_CLI_SECRET environment variable. See keyInput.resolve for
// how the source is chosen and when to call it.
func resolveHSSecret(cmd *cobra.Command, use string, forDecode bool) ([]byte, error) {
	secret, err := hsSecretInput.resolve(cmd)
	if err != nil {
		return nil, err
	}
	if len(secret) == 0 {
		return nil, missingHSSecretError(use, forDecode)
	}
	return secret, nil
}

// missingPasetoKeyError builds the user-facing error when no PASETO local key was
// supplied.
func missingPasetoKeyError(forDecode bool) error {
	if forDecode {
		//nolint:revive,staticcheck // User-facing error message with proper formatting
		return userError(`Error: key is required

Local PASETO tokens are decrypted with the same symmetric key used to encode them.

Example usage:
  jwt-cli paseto decode local --key-file paseto.key --token "v4.local.xxxxx"
  printf '%s' "$KEY" | jwt-cli paseto decode local --key - --token "v4.local.xxxxx"
  JWT_CLI_PASETO_KEY="$KEY" jwt-cli paseto decode local --token "v4.local.xxxxx"
  jwt-cli paseto decode local --key "$KEY" --token "v4.local.xxxxx"

Tip: The key must be hex-encoded and 32 bytes long.`)
	}

	//nolint:revive,staticcheck // User-facing error message with proper formatting
	return userError(`Error: key is required

Local PASETO tokens are encrypted with a symmetric key that must be kept confidential.

Example usage:
  jwt-cli paseto encode local --key-file paseto.key --payload '{"user":"alice"}'
  printf '%s' "$KEY" | jwt-cli paseto encode local --key - --payload '{"user":"alice"}'
  JWT_CLI_PASETO_KEY="$KEY" jwt-cli paseto encode local --payload '{"user":"alice"}'
  jwt-cli paseto encode local --key "$KEY" --payload '{"user":"alice"}'

Tip: The key must be hex-encoded and 32 bytes long. Generate one with
     'openssl rand -hex 32 > paseto.key'.`)
}

// resolvePasetoKey loads the hex-encoded PASETO local key from --key-file, stdin
// (--key -), --key, or the JWT_CLI_PASETO_KEY environment variable. See
// keyInput.resolve for how the source is chosen and when to call it.
//
// The key is returned as the string pkg/paseto takes. That copy cannot be
// cleared, so unlike the HMAC secret it is not zeroed after use.
func resolvePasetoKey(cmd *cobra.Command, forDecode bool) (string, error) {
	key, err := pasetoKeyInput.resolve(cmd)
	if err != nil {
		return "", err
	}
	if len(key) == 0 {
		return "", missingPasetoKeyError(forDecode)
	}
	return string(key), nil
}
