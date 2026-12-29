package cmd

import (
	"github.com/spf13/cobra"
)

// decodeCmd represents the decode command.
var decodeCmd = &cobra.Command{
	Use:   "decode <algorithm>",
	Short: "Decode a JWT token",
	Long: `Decode a JWT token and verify its signature.

Time-based claims are not validated by default: an expired token still decodes.
Use --validate-claims to reject expired or not-yet-valid tokens.`,
	ValidArgs: jwtAlgorithms,
}
