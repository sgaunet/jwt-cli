package cmd

import (
	"github.com/spf13/cobra"
)

// encodeCmd represents the encode command.
var encodeCmd = &cobra.Command{
	Use:       "encode <algorithm>",
	Short:     "Encode a JWT token",
	Long:      `Encode a JSON payload into a signed JWT token.`,
	ValidArgs: jwtAlgorithms,
}
