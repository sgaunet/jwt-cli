package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/sgaunet/jwt-cli/pkg/paseto"
)

// CommandOutput represents the structured output format for all commands.
// It provides a consistent interface for both JSON and human-readable output modes.
type CommandOutput struct {
	// Success indicates whether the operation completed successfully
	Success bool `json:"success"`

	// Data holds structured output that is neither a token nor a claim set,
	// currently the key-generation recipes emitted by genkeys
	Data any `json:"data,omitempty"`

	// Claims holds the claims of a decoded JWT or PASETO token
	Claims any `json:"claims,omitempty"`

	// Token holds the encoded JWT or PASETO token string
	Token string `json:"token,omitempty"`

	// Footer holds a decoded PASETO token's footer, which the format
	// authenticates but keeps outside the claim set. Empty for JWT.
	Footer string `json:"footer,omitempty"`

	// Error holds the error message if Success is false
	Error string `json:"error,omitempty"`
}

// jsonFlagArg is the long form of --json as it appears in os.Args.
const jsonFlagArg = "--json"

// errorPrefix introduces every error printed as plain text. It belongs to that
// rendering alone: a message never carries it, so the JSON "error" field stays
// free of it.
const errorPrefix = "Error: "

// wantsJSONOutput reports whether raw arguments ask for JSON output.
//
// Cobra abandons a command at the first flag it cannot parse, and reports an
// unknown command before binding any flag at all, so in those cases --json never
// reaches jsonOutput and a failure would be rendered as plain text - breaking
// the promise output() makes. Execute() consults this on the failure path to
// recover the intent from the arguments themselves.
//
// pflag's rules are mirrored: "--" ends flag parsing, and the last occurrence
// wins. An unparseable value is ignored, since Cobra reports that itself.
//
// The -j shorthand counts only after the word "version", the one command that
// declares it.
func wantsJSONOutput(args []string) bool {
	want := false
	command := ""
	for _, arg := range args {
		if arg == "--" {
			break
		}
		if !strings.HasPrefix(arg, "-") {
			if command == "" {
				command = arg
			}
			continue
		}

		name, value, hasValue := strings.Cut(arg, "=")
		if name != jsonFlagArg && (command != versionCmdName || !isJSONShorthand(name)) {
			continue
		}
		if !hasValue {
			want = true
		} else if parsed, err := strconv.ParseBool(value); err == nil {
			want = parsed
		}
	}
	return want
}

// isJSONShorthand reports whether arg is -j, alone or grouped with the other
// shorthands of the version command, as in -sj. Those are all boolean, so none
// of them can take the rest of the group as its value.
func isJSONShorthand(arg string) bool {
	return !strings.HasPrefix(arg, "--") && strings.Contains(arg, "j")
}

// output writes the command result to stdout in either JSON or human-readable format.
// In JSON mode, it always outputs valid JSON regardless of success/failure.
// In human-readable mode, errors are written to stderr.
// Note: This function does NOT call os.Exit(). Exit handling is done by the caller
// through Cobra's error return mechanism and root.Execute().
func output(out CommandOutput) {
	if jsonOutput {
		outputJSON(out)
		return
	}
	outputHumanReadable(out)
}

// outputJSON writes the output in JSON format.
func outputJSON(out CommandOutput) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		// This should never happen, but if JSON encoding fails, output a minimal error
		fmt.Fprintf(os.Stderr, `{"success":false,"error":"failed to encode JSON output: %s"}`+"\n", err)
	}
}

// outputHumanReadable writes the output in human-readable format.
func outputHumanReadable(out CommandOutput) {
	if out.Error != "" {
		fmt.Fprintln(os.Stderr, errorPrefix+out.Error)
		return
	}
	if out.Token != "" {
		fmt.Println(out.Token)
	}
	if out.Claims != nil {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(out.Claims); err != nil {
			fmt.Fprintf(os.Stderr, "%sfailed to encode claims: %s\n", errorPrefix, err)
		}
	}
	// Only a PASETO token can carry a footer, and only when it has one, so this
	// line never appears for JWT or for the footerless tokens jwt-cli produces.
	if out.Footer != "" {
		fmt.Printf("footer: %s\n", out.Footer)
	}
}

// reportedError marks an error whose message output() has already rendered, so
// Execute() does not print it a second time.
type reportedError struct {
	msg string
}

// Error returns the message that was already reported to the user.
func (e *reportedError) Error() string {
	return e.msg
}

// userError reports a user-facing failure through output() and returns it so
// Cobra exits non-zero.
//
// Every command failure is routed through output(): rootCmd sets SilenceErrors,
// so an error merely returned from RunE would exit 1 without printing anything,
// and only output() renders the --json failure envelope.
func userError(msg string) error {
	output(CommandOutput{Success: false, Error: msg})
	return &reportedError{msg: msg}
}

// userErrorf is userError with printf-style formatting.
func userErrorf(format string, a ...any) error {
	return userError(fmt.Sprintf(format, a...))
}

// reportError prints an error that no command has rendered yet, such as Cobra's
// own flag-parse and unknown-command errors. Errors produced by userError are
// skipped, since their message has already been printed.
func reportError(err error) {
	var reported *reportedError
	if errors.As(err, &reported) {
		return
	}
	output(CommandOutput{Success: false, Error: err.Error()})
}

// outputRecipe emits a key-generation recipe, honouring --json.
//
// The human-readable form is the recipe lines verbatim, one per line, because
// callers pipe it into a shell - the integration suite runs
// eval "$(jwt-cli paseto genkeys v3 | grep '^openssl' | tail -2)". That text is
// therefore a compatibility surface and must not change. Under --json the same
// recipe is emitted as structured data instead, with the comment lines dropped:
// a machine consumer wants the commands, not the commentary.
func outputRecipe(data any, lines []string) {
	if jsonOutput {
		output(CommandOutput{Success: true, Data: data})
		return
	}
	for _, line := range lines {
		fmt.Println(line)
	}
}

// outputToken emits a freshly encoded token, honouring --json.
func outputToken(token string) {
	output(CommandOutput{Success: true, Token: token})
}

// outputPasetoClaims emits a decoded PASETO token's claims and, when it carries
// one, its footer, honouring --json.
//
// PASETO authenticates the footer but keeps it outside the claim set, so it is
// reported as its own field rather than merged into the claims: a token with a
// claim legitimately named "footer" would otherwise have it overwritten. A
// footerless token produces exactly the output outputClaims would.
func outputPasetoClaims(decoded paseto.DecodedToken) {
	if len(decoded.Footer) == 0 {
		outputClaims(decoded.Claims)
		return
	}

	var claimsData any
	if err := json.Unmarshal([]byte(decoded.Claims), &claimsData); err != nil {
		claimsData = decoded.Claims
	}
	output(CommandOutput{Success: true, Claims: claimsData, Footer: string(decoded.Footer)})
}

// outputClaims emits decoded claims, honouring --json.
func outputClaims(claims string) {
	// Parse claims string as JSON for structured output
	var claimsData any
	if err := json.Unmarshal([]byte(claims), &claimsData); err != nil {
		// If claims aren't valid JSON, treat as raw string
		claimsData = claims
	}
	output(CommandOutput{Success: true, Claims: claimsData})
}
