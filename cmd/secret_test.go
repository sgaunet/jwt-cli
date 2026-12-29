package cmd

import (
	"bytes"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/sgaunet/jwt-cli/internal/keyfile"
	"github.com/sgaunet/jwt-cli/pkg/cryptojwt"
	"github.com/spf13/cobra"
)

func newTestHS256EncodeCmd() *cobra.Command {
	return createHSEncodeCommand(
		"hs256",
		"Test",
		"Test",
		"Test",
		cryptojwt.NewHS256EncoderWithOptions,
	)
}

func newTestHS256DecodeCmd() *cobra.Command {
	return createHSDecodeCommand(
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

// unreadableStdin stands in for a terminal nobody is typing at. A real one
// blocks the command forever; this one fails the test instead.
type unreadableStdin struct{ t *testing.T }

func (r unreadableStdin) Read([]byte) (int, error) {
	r.t.Helper()
	r.t.Error("stdin was read before the other inputs were validated")
	return 0, io.EOF
}

// TestInvalidInputReportedBeforeReadingStdin pins the order of checks: a command
// that is going to fail for a reason unrelated to the key must say so without
// first waiting for a key on stdin.
func TestInvalidInputReportedBeforeReadingStdin(t *testing.T) {
	tests := []struct {
		name string
		cmd  *cobra.Command
		args []string
		want string
	}{
		{
			name: "hs256 encode without payload",
			cmd:  newTestHS256EncodeCmd(),
			args: []string{"--secret", "-"},
			want: "payload is required",
		},
		{
			name: "hs256 decode without token",
			cmd:  newTestHS256DecodeCmd(),
			args: []string{"--secret", "-"},
			want: "token is required",
		},
		{
			name: "hs256 decode with negative clock skew",
			cmd:  newTestHS256DecodeCmd(),
			args: []string{"--secret", "-", "--token", "a.b.c", "--clock-skew", "-5m"},
			want: "must not be negative",
		},
		{
			name: "paseto encode without payload",
			cmd:  createPasetoEncodeLocalCommand(),
			args: []string{"--key", "-"},
			want: "payload is required",
		},
		{
			name: "paseto encode with unsupported version",
			cmd:  createPasetoEncodeLocalCommand(),
			args: []string{"--key", "-", "--payload", validPayload, "--version", "v9"},
			want: "unsupported PASETO version",
		},
		{
			name: "paseto decode without token",
			cmd:  createPasetoDecodeLocalCommand(),
			args: []string{"--key", "-"},
			want: "token is required",
		},
		{
			name: "paseto decode with unsupported version",
			cmd:  createPasetoDecodeLocalCommand(),
			args: []string{"--key", "-", "--token", "v4.local.x", "--version", "v9"},
			want: "unsupported PASETO version",
		},
		{
			name: "paseto decode with negative clock skew",
			cmd:  createPasetoDecodeLocalCommand(),
			args: []string{"--key", "-", "--token", "v4.local.x", "--clock-skew", "-5m"},
			want: "must not be negative",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.cmd.SetIn(unreadableStdin{t})

			_, err := executeCommand(tt.cmd, tt.args...)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("expected %q error, got: %v", tt.want, err)
			}
		})
	}
}

// TestHSHelpExamples checks that the help shows every way to supply the secret,
// and that the inline one can be pasted: the previous examples were all a byte
// or two short of the minimum and failed as weak.
func TestHSHelpExamples(t *testing.T) {
	tests := []struct {
		cmd      *cobra.Command
		minBytes int
	}{
		{encodeHS256Cmd, 32},
		{encodeHS384Cmd, 48},
		{encodeHS512Cmd, 64},
		{decodeHS256Cmd, 32},
		{decodeHS384Cmd, 48},
		{decodeHS512Cmd, 64},
	}

	for _, tt := range tests {
		t.Run(tt.cmd.CommandPath(), func(t *testing.T) {
			for _, want := range []string{"--secret-file ", "--secret -\n", envHSSecret + "="} {
				if !strings.Contains(tt.cmd.Example, want) {
					t.Errorf("examples should show %q", want)
				}
			}

			checkInlineSecrets(t, tt.cmd, tt.minBytes)
		})
	}

	// The root examples are HS256 ones.
	t.Run(rootCmd.CommandPath(), func(t *testing.T) {
		checkInlineSecrets(t, rootCmd, 32)
	})
}

// checkInlineSecrets checks that the examples of cmd show a secret on the command
// line, and that each one is long enough to be accepted.
func checkInlineSecrets(t *testing.T, cmd *cobra.Command, minBytes int) {
	t.Helper()
	inlineSecret := regexp.MustCompile(`--secret ['"]([^'"$]+)['"]`)

	matches := inlineSecret.FindAllStringSubmatch(cmd.Example, -1)
	if len(matches) == 0 {
		t.Error("examples should show an inline secret")
	}
	for _, m := range matches {
		if len(m[1]) < minBytes {
			t.Errorf("example secret %q is %d bytes, below the minimum of %d", m[1], len(m[1]), minBytes)
		}
	}
}

// decodePasetoLocal decodes token with a fresh command instance and checks that
// the claims came back.
func decodePasetoLocal(t *testing.T, stdin io.Reader, args ...string) {
	t.Helper()
	cmd := createPasetoDecodeLocalCommand()
	cmd.SetIn(stdin)
	out, err := executeCommand(cmd, args...)
	if err != nil {
		t.Fatalf("decode failed: %v", err)
	}
	if !strings.Contains(out, "John Doe") {
		t.Errorf("expected decoded payload to contain John Doe, got: %s", out)
	}
}

// TestPasetoKeySources round-trips a token through each way of supplying the key.
// Each token is also decoded with --key, which proves that the source yielded
// the expected key and not merely the same wrong one twice.
func TestPasetoKeySources(t *testing.T) {
	for _, version := range pasetoVersions {
		for _, newline := range []string{"", "\n", "\r\n"} {
			t.Run(fmt.Sprintf("%s file ending in %q", version, newline), func(t *testing.T) {
				path := createTempFile(t, []byte(pasetoTestKey+newline))
				token := encodePasetoLocal(t, "--version", version, "--key-file", path, "--payload", validPayload)

				decodePasetoLocal(t, unreadableStdin{t}, "--version", version, "--key", pasetoTestKey, "--token", token)
				decodePasetoLocal(t, unreadableStdin{t}, "--version", version, "--key-file", path, "--token", token)
			})
		}
	}

	t.Run("stdin", func(t *testing.T) {
		cmd := createPasetoEncodeLocalCommand()
		cmd.SetIn(strings.NewReader(pasetoTestKey + "\n"))
		out, err := executeCommand(cmd, "--key", "-", "--payload", validPayload)
		if err != nil {
			t.Fatalf("encode with --key - failed: %v", err)
		}
		token := strings.TrimSpace(out)

		decodePasetoLocal(t, unreadableStdin{t}, "--key", pasetoTestKey, "--token", token)
		decodePasetoLocal(t, strings.NewReader(pasetoTestKey), "--key", "-", "--token", token)
	})

	t.Run("environment", func(t *testing.T) {
		t.Setenv(envPasetoKey, pasetoTestKey)
		token := encodePasetoLocal(t, "--payload", validPayload)

		decodePasetoLocal(t, unreadableStdin{t}, "--key", pasetoTestKey, "--token", token)
		decodePasetoLocal(t, unreadableStdin{t}, "--token", token)
	})

	t.Run("flag overrides environment", func(t *testing.T) {
		t.Setenv(envPasetoKey, strings.Repeat("ab", 32))
		path := createTempFile(t, []byte(pasetoTestKey))
		token := encodePasetoLocal(t, "--key-file", path, "--payload", validPayload)

		decodePasetoLocal(t, unreadableStdin{t}, "--key", pasetoTestKey, "--token", token)
	})
}

// TestPasetoKeySourceErrors runs with a usable key in the environment throughout:
// a flag that was given but yields nothing must fail rather than fall back to it.
func TestPasetoKeySourceErrors(t *testing.T) {
	t.Setenv(envPasetoKey, pasetoTestKey)

	oversized := bytes.Repeat([]byte("a"), keyfile.MaxSize+1)
	tests := []struct {
		name  string
		stdin string
		args  []string
		want  string
	}{
		{name: "empty --key", args: []string{"--key", ""}, want: "key is required"},
		{name: "empty --key-file", args: []string{"--key-file", ""}, want: "key is required"},
		{name: "empty file", args: []string{"--key-file", createTempFile(t, []byte("\n"))}, want: "key is required"},
		{name: "empty stdin", stdin: "\n", args: []string{"--key", "-"}, want: "key is required"},
		{name: "missing file", args: []string{"--key-file", t.TempDir() + "/none"}, want: "failed to read key file"},
		{name: "oversized file", args: []string{"--key-file", createTempFile(t, oversized)}, want: "too large"},
		{name: "oversized stdin", stdin: string(oversized), args: []string{"--key", "-"}, want: "failed to read key from stdin"},
		{
			name: "both flags",
			args: []string{"--key", pasetoTestKey, "--key-file", createTempFile(t, []byte(pasetoTestKey))},
			want: "--key and --key-file are mutually exclusive",
		},
	}

	commands := []struct {
		name  string
		build func() *cobra.Command
		args  []string
	}{
		{"encode", createPasetoEncodeLocalCommand, []string{"--payload", validPayload}},
		{"decode", createPasetoDecodeLocalCommand, []string{"--token", "v4.local.x"}},
	}

	for _, c := range commands {
		for _, tt := range tests {
			t.Run(c.name+" "+tt.name, func(t *testing.T) {
				cmd := c.build()
				cmd.SetIn(strings.NewReader(tt.stdin))

				_, err := executeCommand(cmd, slices.Concat(c.args, tt.args)...)
				if err == nil || !strings.Contains(err.Error(), tt.want) {
					t.Fatalf("expected %q error, got: %v", tt.want, err)
				}
			})
		}
	}
}
