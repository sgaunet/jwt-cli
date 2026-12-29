package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"runtime/debug"

	"github.com/spf13/cobra"
)

var (
	version   = "development"
	commit    = "none"
	buildDate = "unknown"
)

const shortHashLength = 8

// versionCmdName is the name of the version command.
const versionCmdName = "version"

// VersionInfo holds detailed version and build information.
type VersionInfo struct {
	Version   string `json:"version"`
	Commit    string `json:"commit"`
	BuildDate string `json:"build_date"`
	GoVersion string `json:"go_version"`
	Platform  string `json:"platform"`
	Compiler  string `json:"compiler"`
}

// getVersionInfo returns detailed version and build information.
func getVersionInfo() VersionInfo {
	info := VersionInfo{
		Version:   version,
		Commit:    commit,
		BuildDate: buildDate,
		GoVersion: runtime.Version(),
		Platform:  runtime.GOOS + "/" + runtime.GOARCH,
		Compiler:  runtime.Compiler,
	}

	// Try to get build info from runtime (useful for local development).
	// Missing build info is not an error: the settings stay empty and the
	// link-time values above are returned unchanged.
	var settings []debug.BuildSetting
	if bi, ok := debug.ReadBuildInfo(); ok {
		settings = bi.Settings
	}

	return applyBuildSettings(info, settings)
}

// applyBuildSettings fills the commit and build date from the VCS settings embedded
// by the Go toolchain, leaving values already injected at link time untouched.
// It is pure so the truncation and precedence rules are testable without a real
// build info, which never carries vcs.* keys under "go test".
func applyBuildSettings(info VersionInfo, settings []debug.BuildSetting) VersionInfo {
	for _, setting := range settings {
		if setting.Key == "vcs.revision" && info.Commit == "none" {
			// Use short hash (first 8 chars)
			if len(setting.Value) >= shortHashLength {
				info.Commit = setting.Value[:shortHashLength]
			} else {
				info.Commit = setting.Value
			}
		}
		if setting.Key == "vcs.time" && info.BuildDate == "unknown" {
			info.BuildDate = setting.Value
		}
	}

	return info
}

// versionCmd represents the version command.
var versionCmd = &cobra.Command{
	Use:   versionCmdName,
	Short: "Print version information",
	Long: `Print detailed version and build information for jwt-cli.

Use --json flag for machine-readable output.
Use --short flag for compact output (version only).
With both, the JSON object holds the version alone.`,
	Args: cobra.NoArgs,
	Run: func(cmd *cobra.Command, _ []string) {
		info := getVersionInfo()

		jsonOutput, _ := cmd.Flags().GetBool("json")
		shortOutput, _ := cmd.Flags().GetBool("short")

		if jsonOutput {
			var data any = info
			if shortOutput {
				data = map[string]string{"version": info.Version}
			}
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			if err := enc.Encode(data); err != nil {
				fmt.Fprintf(os.Stderr, "%sfailed to encode JSON: %v\n", errorPrefix, err)
			}
			return
		}

		if shortOutput {
			fmt.Println(info.Version)
			return
		}

		// Default format
		fmt.Printf("jwt-cli version: %s\n", info.Version)
		fmt.Printf("Git commit: %s\n", info.Commit)
		fmt.Printf("Build date: %s\n", info.BuildDate)
		fmt.Printf("Go version: %s\n", info.GoVersion)
		fmt.Printf("Platform: %s\n", info.Platform)
		fmt.Printf("Compiler: %s\n", info.Compiler)
	},
}

func init() {
	// This local --json deliberately shadows root's persistent one. Cobra lets a
	// local flag win, so the package-level jsonOutput stays false and version
	// keeps emitting a bare {"version":...} object rather than the
	// {"success":true,...} envelope every other command uses. Build metadata is
	// not a token result, and scripts already parse .version directly, so the
	// shape is kept as-is; -j exists only here for the same reason.
	versionCmd.Flags().BoolP("json", "j", false, "output in JSON format")
	versionCmd.Flags().BoolP("short", "s", false, "output version only")
	rootCmd.AddCommand(versionCmd)
}
