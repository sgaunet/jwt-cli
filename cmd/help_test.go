package cmd

import (
	"regexp"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

// TestGenkeysExamplesUseEval pins the working form of "run the output". A bare
// $(jwt-cli genkeys ...) joins the recipe's lines into one command, which
// generates nothing.
func TestGenkeysExamplesUseEval(t *testing.T) {
	bare := regexp.MustCompile(`(?m)^\s*\$\(`)

	commands := append(leafCommands(genkeysCmd), leafCommands(pasetoGenkeysCmd)...)
	for _, cmd := range append(commands, genkeysCmd, pasetoGenkeysCmd) {
		t.Run(cmd.CommandPath(), func(t *testing.T) {
			if bare.MatchString(cmd.Example) {
				t.Errorf("an example runs $(...) without eval: %s", cmd.Example)
			}
			if !strings.Contains(cmd.Example, `eval "$(jwt-cli `) {
				t.Errorf("examples should show how to run the output, got: %s", cmd.Example)
			}
		})
	}
}

// TestExamplesUseGenkeysFileNames checks that the key files in the examples are
// the ones "genkeys <algorithm>" writes, so the help can be followed in order.
func TestExamplesUseGenkeysFileNames(t *testing.T) {
	keyFile := regexp.MustCompile(`--(private|public)-key ([^\s)]+)`)

	for _, group := range []*cobra.Command{encodeCmd, decodeCmd} {
		for _, cmd := range leafCommands(group) {
			if strings.HasPrefix(cmd.Name(), "hs") {
				continue
			}
			t.Run(cmd.CommandPath(), func(t *testing.T) {
				matches := keyFile.FindAllStringSubmatch(cmd.Example, -1)
				if len(matches) == 0 {
					t.Error("examples should show a key file")
				}
				for _, m := range matches {
					want := examplePrivateKey(cmd.Name())
					if m[1] == "public" {
						want = examplePublicKey(cmd.Name())
					}
					if m[2] != want {
						t.Errorf("example uses %s, but genkeys writes %s", m[2], want)
					}
				}
			})
		}
	}

	for _, cmd := range leafCommands(genkeysCmd) {
		for _, name := range []string{examplePrivateKey(cmd.Name()), examplePublicKey(cmd.Name())} {
			if out := captureStdout(t, func() { cmd.Run(cmd, nil) }); !strings.Contains(out, name) {
				t.Errorf("%s should write %s, got: %s", cmd.CommandPath(), name, out)
			}
		}
	}
}

// TestDecodeHelpIsComplete checks that sibling decode commands document the same
// things, rather than leaving them to the first of the family.
func TestDecodeHelpIsComplete(t *testing.T) {
	for _, cmd := range leafCommands(decodeCmd) {
		t.Run(cmd.CommandPath(), func(t *testing.T) {
			want := []string{"--validate-claims", "--clock-skew"}
			switch cmd.Name()[:2] {
			case "hs":
				want = append(want, "Secret Requirements:")
			case "rs":
				want = append(want, "Key Requirements:", "2048-bit", "the public key is\nused")
			case "es":
				want = append(want, "Key Requirements:", "curve", "the public key is\nused")
			}
			for _, w := range want {
				if !strings.Contains(cmd.Long, w) {
					t.Errorf("help should mention %q", w)
				}
			}
		})
	}
}
