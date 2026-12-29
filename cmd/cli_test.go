package cmd

import (
	"crypto/elliptic"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	gopaseto "aidanwoods.dev/go-paseto"
)

// These tests run the whole program through runCLI, for what only shows from the
// outside: the exit code, which stream a message goes to, and Execute() itself.

// TestExitCodes pins that every kind of failure exits with exactly 1. The Venom
// suite cannot: it uses "go run", which reports 1 for any non-zero code.
//
// It also pins how an error is printed. "Error: " belongs to the plain-text
// rendering, so it appears once there and never in the JSON "error" field.
func TestExitCodes(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string // how the message starts, without any prefix
	}{
		{"unknown command", []string{"bogus"}, `unknown command "bogus"`},
		{"unknown algorithm", []string{"encode", "hs257"}, `invalid argument "hs257"`},
		{"unknown flag", []string{"encode", "hs256", "--bogus"}, "unknown flag: --bogus"},
		{"trailing argument", []string{"version", "extra"}, `unknown command "extra"`},
		{"missing payload", []string{"encode", "hs256"}, "payload is required"},
		{"missing token", []string{"decode", "rs256"}, "token is required"},
		{"weak secret", []string{"encode", "hs256", "--payload", "{}", "--secret", "x"}, "encoding failed: weak secret"},
		{"both secret flags", []string{"encode", "hs256", "--secret", "x", "--secret-file", "y"}, "--secret and --secret-file are mutually exclusive"},
		{"missing JWT key file", []string{"encode", "rs256", "--payload", "{}", "--private-key", "none.pem"}, "encoding failed: invalid key: error reading private key file"},
		{"missing PASETO signing key file", []string{"paseto", "encode", "public", "--payload", "{}", "--private-key", "none.pem"}, "encoding failed: invalid key: error reading private key file"},
		{"missing PASETO public key file", []string{"paseto", "decode", "public", "--token", "x", "--public-key", "none.pem"}, "decoding failed: invalid key: error reading public key file"},
		{"bad PASETO local key", []string{"paseto", "decode", "local", "--token", "x", "--key", "zz"}, "decoding failed: invalid key"},
		{"negative clock skew", []string{"decode", "es256", "--clock-skew", "-5m"}, "--clock-skew must not be negative"},
		{"unsupported PASETO version", []string{"paseto", "encode", "local", "--version", "v9"}, "unsupported PASETO version"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			plain := runCLI(t, tt.args...)
			if plain.exitCode != 1 {
				t.Errorf("exit code = %d, want 1", plain.exitCode)
			}
			if plain.stdout != "" {
				t.Errorf("expected nothing on stdout, got: %s", plain.stdout)
			}
			if !strings.HasPrefix(plain.stderr, "Error: "+tt.want) {
				t.Errorf("stderr should start with %q, got: %s", "Error: "+tt.want, plain.stderr)
			}

			inJSON := runCLI(t, append([]string{"--json"}, tt.args...)...)
			if inJSON.exitCode != 1 {
				t.Errorf("exit code with --json = %d, want 1", inJSON.exitCode)
			}
			if inJSON.stderr != "" {
				t.Errorf("expected nothing on stderr with --json, got: %s", inJSON.stderr)
			}
			if msg := failureMessage(t, inJSON); !strings.HasPrefix(msg, tt.want) {
				t.Errorf(`"error" should start with %q, got: %s`, tt.want, msg)
			}
		})
	}
}

// failureMessage returns the "error" field of the --json failure envelope.
func failureMessage(t *testing.T, res cliResult) string {
	t.Helper()
	var envelope CommandOutput
	if err := json.Unmarshal([]byte(res.stdout), &envelope); err != nil {
		t.Fatalf("expected a JSON envelope on stdout, got %q: %v", res.stdout, err)
	}
	if envelope.Success {
		t.Error(`expected "success": false`)
	}
	return envelope.Error
}

// TestCheckOrder pins which mistake is reported when a command has several: the
// flags first, then the payload or token, then the key. Every command follows
// it, so fixing one mistake never reveals one the user could have been told
// about earlier.
func TestCheckOrder(t *testing.T) {
	const (
		skew    = "--clock-skew must not be negative"
		version = "unsupported PASETO version"
	)
	negativeSkew := []string{"--clock-skew", "-5m"}
	badVersion := []string{"--version", "v9"}

	tests := []struct {
		command  string
		badFlags []string // several bad flags at once; flagErr names the one reported
		flagErr  string
		input    string // the payload or token flag
		inputErr string
		keyErr   string
	}{
		{"encode hs256", []string{"--secret", "x", "--secret-file", "y"}, "mutually exclusive", "--payload", "payload is required", "secret is required"},
		{"encode rs256", nil, "", "--payload", "payload is required", "private key file is required"},
		{"encode es256", nil, "", "--payload", "payload is required", "private key file is required"},
		{"decode hs256", negativeSkew, skew, "--token", "token is required", "secret is required"},
		{"decode rs256", negativeSkew, skew, "--token", "token is required", "key file is required"},
		{"decode es256", negativeSkew, skew, "--token", "token is required", "key file is required"},
		{"paseto encode local", append(badVersion, "--key", "x", "--key-file", "y"), version, "--payload", "payload is required", "key is required"},
		{"paseto encode public", badVersion, version, "--payload", "payload is required", "private key file is required"},
		{"paseto decode local", append(badVersion, negativeSkew...), version, "--token", "token is required", "key is required"},
		{"paseto decode public", append(badVersion, negativeSkew...), version, "--token", "token is required", "key file is required"},
	}

	for _, tt := range tests {
		t.Run(tt.command, func(t *testing.T) {
			t.Parallel()
			command := strings.Fields(tt.command)

			check := func(want string, extra ...string) {
				t.Helper()
				first, _, _ := strings.Cut(runCLI(t, slices.Concat(command, extra)...).stderr, "\n")
				if !strings.Contains(first, want) {
					t.Errorf("%s %v: expected %q first, got: %s", tt.command, extra, want, first)
				}
			}
			if tt.badFlags != nil {
				check(tt.flagErr, tt.badFlags...)
			}
			check(tt.inputErr)
			check(tt.keyErr, tt.input, "{}")
		})
	}
}

// TestErrorExamplesNameTheFailingCommand covers the two messages shared by
// several commands, whose example used to show one fixed command.
func TestErrorExamplesNameTheFailingCommand(t *testing.T) {
	tests := [][]string{
		{"decode", "es384", "--clock-skew", "-5m"},
		{"paseto", "decode", "public", "--clock-skew", "-5m"},
		{"paseto", "encode", "public", "--version", "v9"},
	}
	for _, args := range tests {
		command := strings.Join(args[:len(args)-2], " ")
		t.Run(command, func(t *testing.T) {
			t.Parallel()
			if got := runCLI(t, args...).stderr; !strings.Contains(got, "  jwt-cli "+command+" --") {
				t.Errorf("expected an example for %q, got: %s", command, got)
			}
		})
	}
}

// TestAsymmetricDecodeValidatesClaims runs --validate-claims and --clock-skew
// through each RS and ES command. The HMAC commands have a factory of their own,
// so TestHSDecodeCommand_ClaimsValidation says nothing about these.
func TestAsymmetricDecodeValidatesClaims(t *testing.T) {
	type keyPair struct{ private, public string }
	pair := func(private, public string) keyPair { return keyPair{private, public} }

	rsa := pair(generateRSAKeyPair(t))
	keys := map[string]keyPair{
		"rs256": rsa, "rs384": rsa, "rs512": rsa,
		"es256": pair(generateECDSAKeyPair(t, elliptic.P256())),
		"es384": pair(generateECDSAKeyPair(t, elliptic.P384())),
		"es512": pair(generateECDSAKeyPair(t, elliptic.P521())),
	}

	now := time.Now().Unix()
	expired := fmt.Sprintf(`{"user":"alice","exp":%d}`, now-600)
	tests := []struct {
		name    string
		payload string
		flags   []string
		want    string // the expected error; empty when the token is accepted
	}{
		{"expired, by default", expired, nil, ""},
		{"expired, validated", expired, []string{"--validate-claims"}, "token is expired"},
		{"expired, inside the skew", expired, []string{"--validate-claims", "--clock-skew", "1h"}, ""},
		{"expired, outside the skew", expired, []string{"--validate-claims", "--clock-skew", "1m"}, "token is expired"},
		{"not valid yet", fmt.Sprintf(`{"nbf":%d}`, now+600), []string{"--validate-claims"}, "token is not valid yet"},
		{"issued in the future", fmt.Sprintf(`{"iat":%d}`, now+600), []string{"--validate-claims"}, "token used before issued"},
		{"negative skew", expired, []string{"--clock-skew", "-5m"}, "must not be negative"},
	}

	for alg, key := range keys {
		t.Run(alg, func(t *testing.T) {
			t.Parallel()
			for _, tt := range tests {
				encoded := runCLI(t, "encode", alg, "--payload", tt.payload, "--private-key", key.private)
				if encoded.exitCode != 0 {
					t.Fatalf("Failed to encode: %s", encoded.stderr)
				}
				token := strings.TrimSpace(encoded.stdout)

				for _, keyFlag := range [][]string{{"--public-key", key.public}, {"--private-key", key.private}} {
					res := runCLI(t, slices.Concat([]string{"decode", alg, "--token", token}, keyFlag, tt.flags)...)
					if tt.want == "" && res.exitCode != 0 {
						t.Errorf("%s with %s: expected success, got: %s", tt.name, keyFlag[0], res.stderr)
					}
					if tt.want != "" && (res.exitCode != 1 || !strings.Contains(res.stderr, tt.want)) {
						t.Errorf("%s with %s: expected exit 1 and %q, got exit %d: %s",
							tt.name, keyFlag[0], tt.want, res.exitCode, res.stderr)
					}
				}
			}
		})
	}
}

// TestDecodeTokenLineBreaks pins that a JWT may end with one line break, which
// golang-jwt refuses anywhere in a token. "$(cat file)" leaves a lone CR behind
// when the file ends with CRLF.
func TestDecodeTokenLineBreaks(t *testing.T) {
	const secret = "this-is-a-valid-32-byte-secret!!"
	rsaPrivate, rsaPublic := generateRSAKeyPair(t)
	ecPrivate, ecPublic := generateECDSAKeyPair(t, elliptic.P256())

	const refused = "segment contains line breaks"
	tests := []struct {
		name   string
		mangle func(token string) string
		want   string // the expected error; empty when the token is accepted
	}{
		{"LF", func(s string) string { return s + "\n" }, ""},
		{"CRLF", func(s string) string { return s + "\r\n" }, ""},
		{"lone CR", func(s string) string { return s + "\r" }, ""},
		{"two LF", func(s string) string { return s + "\n\n" }, refused},
		{"inside the token", func(s string) string { return s[:len(s)-5] + "\n" + s[len(s)-5:] }, refused},
		{"nothing but a line break", func(string) string { return "\n" }, "token is required"},
	}

	for _, alg := range []struct {
		name           string
		encode, decode []string
	}{
		{"hs256", []string{"--secret", secret}, []string{"--secret", secret}},
		{"rs256", []string{"--private-key", rsaPrivate}, []string{"--public-key", rsaPublic}},
		{"es256", []string{"--private-key", ecPrivate}, []string{"--public-key", ecPublic}},
	} {
		t.Run(alg.name, func(t *testing.T) {
			t.Parallel()
			encoded := runCLI(t, slices.Concat([]string{"encode", alg.name, "--payload", `{"user":"alice"}`}, alg.encode)...)
			if encoded.exitCode != 0 {
				t.Fatalf("Failed to encode: %s", encoded.stderr)
			}
			token := strings.TrimSpace(encoded.stdout)

			for _, tt := range tests {
				res := runCLI(t, slices.Concat([]string{"decode", alg.name, "--token", tt.mangle(token)}, alg.decode)...)
				if tt.want == "" && (res.exitCode != 0 || !strings.Contains(res.stdout, "alice")) {
					t.Errorf("%s: expected success, got exit %d: %s", tt.name, res.exitCode, res.stderr)
				}
				if tt.want != "" && (res.exitCode != 1 || !strings.Contains(res.stderr, tt.want)) {
					t.Errorf("%s: expected exit 1 and %q, got exit %d: %s", tt.name, tt.want, res.exitCode, res.stderr)
				}
			}
		})
	}
}

// TestFooterOutput covers the footer of a decoded PASETO token in both output
// modes. The token is minted with go-paseto, since jwt-cli never writes one.
func TestFooterOutput(t *testing.T) {
	key := gopaseto.NewV4SymmetricKey()
	token := gopaseto.NewToken()
	token.SetString("user", "alice")
	token.SetFooter([]byte("key-1"))
	args := []string{"paseto", "decode", "local", "--key", key.ExportHex(), "--token", token.V4Encrypt(key, nil)}

	plain := runCLI(t, args...)
	if want := "{\n  \"user\": \"alice\"\n}\nfooter: key-1\n"; plain.stdout != want {
		t.Errorf("stdout = %q, want %q", plain.stdout, want)
	}

	var envelope CommandOutput
	raw := runCLI(t, append(args, "--json")...).stdout
	if err := json.Unmarshal([]byte(raw), &envelope); err != nil {
		t.Fatalf("expected JSON, got %q: %v", raw, err)
	}
	if envelope.Footer != "key-1" {
		t.Errorf(`"footer" = %q, want "key-1"`, envelope.Footer)
	}
}

// TestVersionJSON covers the JSON forms of the version command, whose -j exists
// nowhere else and whose shape is not the usual envelope.
func TestVersionJSON(t *testing.T) {
	for _, tt := range []struct {
		args  []string
		short bool
	}{
		{[]string{"version", "--json"}, false},
		{[]string{"version", "-j"}, false},
		{[]string{"--json", "version"}, false},
		{[]string{"version", "--json", "--short"}, true},
		{[]string{"version", "-sj"}, true},
	} {
		t.Run(strings.Join(tt.args, " "), func(t *testing.T) {
			res := runCLI(t, tt.args...)
			var fields map[string]string
			if err := json.Unmarshal([]byte(res.stdout), &fields); err != nil {
				t.Fatalf("expected a JSON object, got %q: %v", res.stdout, err)
			}
			if fields["version"] == "" {
				t.Errorf(`expected a "version", got: %v`, fields)
			}
			if got := len(fields) == 1; got != tt.short {
				t.Errorf("version alone = %v, want %v: %v", got, tt.short, fields)
			}
		})
	}

	for _, args := range [][]string{{"version", "-j", "extra"}, {"version", "-sj", "extra"}, {"version", "--bogus", "-j"}} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			res := runCLI(t, args...)
			if res.exitCode != 1 || failureMessage(t, res) == "" {
				t.Errorf("expected exit 1 and an error message, got exit %d: %s", res.exitCode, res.stdout)
			}
		})
	}
}

// TestHelpIgnoresJSON pins the documented exception to --json: help text stays
// plain and exits 0, whether it was asked for or shown for a bare group.
func TestHelpIgnoresJSON(t *testing.T) {
	for _, args := range [][]string{
		{"--json", "--help"},
		{"--json", "encode"},
		{"encode", "hs256", "--json", "--help"},
		{"paseto", "decode", "local", "--help", "--json"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			res := runCLI(t, args...)
			if res.exitCode != 0 {
				t.Errorf("exit code = %d, want 0", res.exitCode)
			}
			if !strings.Contains(res.stdout, "\nUsage:\n") || json.Valid([]byte(res.stdout)) {
				t.Errorf("expected plain help text, got: %s", res.stdout)
			}
		})
	}
}

// TestFlagCompletion pins what the shell offers after each flag. Without a
// completion of its own a flag falls back to file names, which is wrong for one
// that takes the value itself.
func TestFlagCompletion(t *testing.T) {
	const (
		noFiles   = ":4" // cobra.ShellCompDirectiveNoFileComp
		extension = ":8" // cobra.ShellCompDirectiveFilterFileExt
		anyFile   = ":0" // cobra.ShellCompDirectiveDefault
	)
	versions := []string{"v2", "v3", "v4", noFiles}
	privateKey := []string{"pem", "key", extension}
	publicKey := []string{"pem", "key", "pub", "crt", extension}

	tests := []struct {
		command string
		flag    string
		want    []string
	}{
		{"encode hs256", "--payload", []string{noFiles}},
		{"encode hs256", "--secret", []string{noFiles}},
		{"encode hs256", "--secret-file", []string{anyFile}},
		{"encode es256", "--private-key", privateKey},
		{"decode hs256", "--token", []string{noFiles}},
		{"decode rs256", "--private-key", privateKey},
		{"decode rs256", "--public-key", publicKey},
		{"decode rs256", "--clock-skew", []string{noFiles}},
		{"paseto encode local", "--key", []string{noFiles}},
		{"paseto encode local", "--key-file", []string{anyFile}},
		{"paseto encode public", "--payload", []string{noFiles}},
		{"paseto encode public", "--version", versions},
		{"paseto decode local", "--version", versions},
		{"paseto decode public", "--public-key", publicKey},
		{"paseto decode public", "--token", []string{noFiles}},
	}

	for _, tt := range tests {
		t.Run(tt.command+" "+tt.flag, func(t *testing.T) {
			t.Parallel()
			args := slices.Concat([]string{"__complete"}, strings.Fields(tt.command), []string{tt.flag, ""})
			if got := strings.Fields(runCLI(t, args...).stdout); !slices.Equal(got, tt.want) {
				t.Errorf("completion = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestInlineKeyMaterialIsUsedAsGiven pins that --secret and JWT_CLI_SECRET keep
// every byte. Only a file and stdin lose a trailing newline, because there it is
// usually an artefact of how the value was written.
func TestInlineKeyMaterialIsUsedAsGiven(t *testing.T) {
	const secret = " " + hs256Secret + "\r\n"

	decode := func(t *testing.T, token, secret string) cliResult {
		t.Helper()
		return runCLI(t, "decode", "hs256", "--token", strings.TrimSpace(token), "--secret", secret)
	}
	check := func(t *testing.T, encoded cliResult) {
		t.Helper()
		if res := decode(t, encoded.stdout, secret); res.exitCode != 0 {
			t.Errorf("expected the exact secret to verify the token, got: %s", res.stderr)
		}
		if res := decode(t, encoded.stdout, strings.TrimSpace(secret)); res.exitCode == 0 {
			t.Error("the trimmed secret verified the token, so it was not used as given")
		}
	}

	t.Run("--secret", func(t *testing.T) {
		check(t, runCLI(t, "encode", "hs256", "--payload", validPayload, "--secret", secret))
	})
	t.Run(envHSSecret, func(t *testing.T) {
		t.Setenv(envHSSecret, secret)
		check(t, runCLI(t, "encode", "hs256", "--payload", validPayload))
	})
}

// TestSwallowedCommand covers a flag written before the first subcommand. Cobra
// takes that subcommand for the flag's value, so what it reports as unknown is
// the word after it.
func TestSwallowedCommand(t *testing.T) {
	jwtDecoders := []string{"es256", "es384", "es512", "hs256", "hs384", "hs512", "rs256", "rs384", "rs512"}
	var fromRoot []string
	for _, alg := range jwtDecoders {
		fromRoot = append(fromRoot, "decode "+alg)
	}

	tests := []struct {
		name    string
		args    []string
		accepts []string // nil when the report must carry no hint
		example string
	}{
		{"boolean flag", []string{"--validate-claims", "decode", "hs256"}, jwtDecoders, "jwt-cli decode es256 --validate-claims ..."},
		{"after --json", []string{"--json=false", "--validate-claims", "decode", "hs256"}, jwtDecoders, "jwt-cli decode es256 --validate-claims ..."},
		{"flag of another command", []string{"--validate-claims", "encode", "hs256"}, fromRoot, "jwt-cli decode es256 --validate-claims ..."},
		{"unknown flag", []string{"--bogus", "decode", "hs256"}, nil, ""},
		{"mistyped command", []string{"--payload", "{}", "bogus"}, nil, ""},
		{"mistyped command alone", []string{"bogus"}, nil, ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := runCLI(t, tt.args...)
			if res.exitCode != 1 || !strings.HasPrefix(res.stderr, "Error: unknown command ") {
				t.Errorf("expected exit 1 and an unknown command, got exit %d: %s", res.exitCode, res.stderr)
			}
			if got := hintedCommands(res.stderr); !slices.Equal(got, tt.accepts) {
				t.Errorf("accepted by %q, want %q", got, tt.accepts)
			}
			if !strings.Contains(res.stderr, tt.example) {
				t.Errorf("expected the example %q, got: %s", tt.example, res.stderr)
			}
		})
	}
}
