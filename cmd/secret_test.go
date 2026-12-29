package cmd

import (
	"bytes"
	"strings"
	"testing"

	"github.com/sgaunet/jwt-cli/internal/keyfile"
	"github.com/sgaunet/jwt-cli/pkg/cryptojwt"
	"github.com/spf13/cobra"
)

func newTestHS256EncodeCmd() *cobra.Command {
	return createHSEncodeCommand(
		"HS256",
		"hs256",
		"Test",
		"Test",
		"Test",
		cryptojwt.NewHS256EncoderWithOptions,
	)
}

func newTestHS256DecodeCmd() *cobra.Command {
	return createHSDecodeCommand(
		"HS256",
		"hs256",
		"Test",
		"Test",
		"Test",
		cryptojwt.NewHS256DecoderWithValidation,
	)
}

func TestHSSecretFileRoundTrip(t *testing.T) {
	tests := []struct {
		name    string
		content string
	}{
		{name: "raw secret", content: hs256Secret},
		{name: "trailing LF stripped", content: hs256Secret + "\n"},
		{name: "trailing CRLF stripped", content: hs256Secret + "\r\n"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			secretFile := createTempFile(t, []byte(tt.content))

			tokenOut, err := executeCommand(newTestHS256EncodeCmd(),
				"--payload", validPayload,
				"--secret-file", secretFile,
			)
			if err != nil {
				t.Fatalf("encode with --secret-file failed: %v", err)
			}

			token := strings.TrimSpace(tokenOut)
			claimsOut, err := executeCommand(newTestHS256DecodeCmd(),
				"--token", token,
				"--secret", hs256Secret,
			)
			if err != nil {
				t.Fatalf("decode with matching --secret failed: %v", err)
			}
			if !strings.Contains(claimsOut, "John Doe") {
				t.Errorf("expected decoded payload to contain John Doe, got: %s", claimsOut)
			}

			claimsOut, err = executeCommand(newTestHS256DecodeCmd(),
				"--token", token,
				"--secret-file", secretFile,
			)
			if err != nil {
				t.Fatalf("decode with --secret-file failed: %v", err)
			}
			if !strings.Contains(claimsOut, "John Doe") {
				t.Errorf("expected decoded payload to contain John Doe, got: %s", claimsOut)
			}
		})
	}
}

// TestTrimSingleNewline pins what counts as the trailing newline. Every other
// byte is key material, so removing one more would sign with a different key
// than the source holds.
func TestTrimSingleNewline(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{name: "empty", in: "", want: ""},
		{name: "no newline", in: "x", want: "x"},
		{name: "LF", in: "x\n", want: "x"},
		{name: "CRLF", in: "x\r\n", want: "x"},
		{name: "lone CR is kept", in: "x\r", want: "x\r"},
		{name: "only the last LF", in: "x\n\n", want: "x\n"},
		{name: "only the last CRLF", in: "x\r\n\r\n", want: "x\r\n"},
		{name: "CR after LF is kept", in: "x\n\r", want: "x\n\r"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := string(trimSingleNewline([]byte(tt.in))); got != tt.want {
				t.Errorf("trimSingleNewline(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestHSSecretFileErrors(t *testing.T) {
	t.Run("missing file", func(t *testing.T) {
		_, err := executeCommand(newTestHS256EncodeCmd(),
			"--payload", validPayload,
			"--secret-file", t.TempDir()+"/does-not-exist",
		)
		if err == nil || !strings.Contains(err.Error(), "failed to read secret file") {
			t.Fatalf("expected failed to read secret file error, got: %v", err)
		}
	})

	t.Run("empty file", func(t *testing.T) {
		secretFile := createTempFile(t, []byte("\n"))
		_, err := executeCommand(newTestHS256EncodeCmd(),
			"--payload", validPayload,
			"--secret-file", secretFile,
		)
		if err == nil || !strings.Contains(err.Error(), "secret is required") {
			t.Fatalf("expected secret is required error, got: %v", err)
		}
	})

	t.Run("oversized file", func(t *testing.T) {
		secretFile := createTempFile(t, bytes.Repeat([]byte("a"), keyfile.MaxSize+1))
		_, err := executeCommand(newTestHS256EncodeCmd(),
			"--payload", validPayload,
			"--secret-file", secretFile,
		)
		if err == nil || !strings.Contains(err.Error(), "too large") {
			t.Fatalf("expected too large error, got: %v", err)
		}
	})
}

func TestHSSecretStdinRoundTrip(t *testing.T) {
	encCmd := newTestHS256EncodeCmd()
	encCmd.SetIn(strings.NewReader(hs256Secret + "\n"))

	tokenOut, err := executeCommand(encCmd,
		"--payload", validPayload,
		"--secret", "-",
	)
	if err != nil {
		t.Fatalf("encode with --secret - failed: %v", err)
	}

	token := strings.TrimSpace(tokenOut)
	decCmd := newTestHS256DecodeCmd()
	decCmd.SetIn(strings.NewReader(hs256Secret + "\r\n"))

	claimsOut, err := executeCommand(decCmd,
		"--token", token,
		"--secret", "-",
	)
	if err != nil {
		t.Fatalf("decode with --secret - failed: %v", err)
	}
	if !strings.Contains(claimsOut, "John Doe") {
		t.Errorf("expected decoded payload to contain John Doe, got: %s", claimsOut)
	}
}

func TestHSSecretStdinErrors(t *testing.T) {
	t.Run("empty stdin", func(t *testing.T) {
		cmd := newTestHS256EncodeCmd()
		cmd.SetIn(strings.NewReader("\n"))

		_, err := executeCommand(cmd,
			"--payload", validPayload,
			"--secret", "-",
		)
		if err == nil || !strings.Contains(err.Error(), "secret is required") {
			t.Fatalf("expected secret is required error, got: %v", err)
		}
	})

	t.Run("oversized stdin", func(t *testing.T) {
		cmd := newTestHS256EncodeCmd()
		cmd.SetIn(bytes.NewReader(bytes.Repeat([]byte("a"), keyfile.MaxSize+1)))

		_, err := executeCommand(cmd,
			"--payload", validPayload,
			"--secret", "-",
		)
		if err == nil || !strings.Contains(err.Error(), "too large") {
			t.Fatalf("expected too large error, got: %v", err)
		}
	})
}

func TestHSSecretEnvVar(t *testing.T) {
	t.Run("encode and decode via env", func(t *testing.T) {
		t.Setenv(envHSSecret, hs256Secret)

		tokenOut, err := executeCommand(newTestHS256EncodeCmd(),
			"--payload", validPayload,
		)
		if err != nil {
			t.Fatalf("encode with %s failed: %v", envHSSecret, err)
		}

		claimsOut, err := executeCommand(newTestHS256DecodeCmd(),
			"--token", strings.TrimSpace(tokenOut),
		)
		if err != nil {
			t.Fatalf("decode with %s failed: %v", envHSSecret, err)
		}
		if !strings.Contains(claimsOut, "John Doe") {
			t.Errorf("expected decoded payload to contain John Doe, got: %s", claimsOut)
		}
	})

	// The typical cause is an unset shell variable (--secret "$UNSET"), which
	// must not silently sign with whatever the environment holds.
	for _, flag := range []string{flagSecret, aliasSecret, flagSecretFile} {
		t.Run("explicit empty --"+flag+" does not fall back to env", func(t *testing.T) {
			t.Setenv(envHSSecret, hs256Secret)

			_, err := executeCommand(newTestHS256EncodeCmd(),
				"--payload", validPayload,
				"--"+flag, "",
			)
			if err == nil || !strings.Contains(err.Error(), "secret is required") {
				t.Fatalf("expected secret is required error, got: %v", err)
			}
		})
	}

	t.Run("explicit --secret-file overrides env", func(t *testing.T) {
		t.Setenv(envHSSecret, "different-secret-that-is-also-32-bytes!!")
		secretFile := createTempFile(t, []byte(hs256Secret))

		tokenOut, err := executeCommand(newTestHS256EncodeCmd(),
			"--payload", validPayload,
			"--secret-file", secretFile,
		)
		if err != nil {
			t.Fatalf("encode with --secret-file failed: %v", err)
		}

		claimsOut, err := executeCommand(newTestHS256DecodeCmd(),
			"--token", strings.TrimSpace(tokenOut),
			"--secret", hs256Secret,
		)
		if err != nil {
			t.Fatalf("expected token to be signed with file secret, got: %v", err)
		}
		if !strings.Contains(claimsOut, "John Doe") {
			t.Errorf("expected decoded payload to contain John Doe, got: %s", claimsOut)
		}
	})
}

func TestHSSecretMutualExclusion(t *testing.T) {
	secretFile := createTempFile(t, []byte(hs256Secret))

	_, err := executeCommand(newTestHS256EncodeCmd(),
		"--payload", validPayload,
		"--secret", hs256Secret,
		"--secret-file", secretFile,
	)
	if err == nil || !strings.Contains(err.Error(), "mutually exclusive") {
		t.Fatalf("expected mutually exclusive error, got: %v", err)
	}
}
