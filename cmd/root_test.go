package cmd

import (
	"slices"
	"strings"
	"testing"
)

// TestRootCommand_HasSubcommands tests that every expected command is
// registered.
//
// The name is what has to be compared: for a word that is no command, Find
// returns the parent it stopped at, and no error below the first level.
func TestRootCommand_HasSubcommands(t *testing.T) {
	jwt := []string{"hs256", "hs384", "hs512", "rs256", "rs384", "rs512", "es256", "es384", "es512"}
	keyPairs := []string{"rs256", "rs384", "rs512", "es256", "es384", "es512"}

	tests := []struct {
		parent string
		want   []string
	}{
		{"", []string{"encode", "decode", "genkeys", "paseto", "version"}},
		{"encode", jwt},
		{"decode", jwt},
		{"genkeys", keyPairs},
		{"paseto", []string{"encode", "decode", "genkeys"}},
		{"paseto encode", []string{"local", "public"}},
		{"paseto decode", []string{"local", "public"}},
		{"paseto genkeys", []string{"v2", "v3", "v4"}},
	}

	for _, tt := range tests {
		for _, name := range tt.want {
			path := slices.Concat(strings.Fields(tt.parent), []string{name})
			cmd, _, err := rootCmd.Find(path)
			if err != nil {
				t.Errorf("Expected to find %q, got error: %v", path, err)
				continue
			}
			if cmd.Name() != name {
				t.Errorf("Expected to find %q, got the command %q", path, cmd.CommandPath())
			}
		}
	}
}
