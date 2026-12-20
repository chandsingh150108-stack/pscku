// Command pscku is the pscku CLI executable. It is a thin entrypoint: all
// argument parsing, configuration loading, command handling, and process
// interaction live in internal/app. The exit status is the deterministic code
// returned by app.RunMain.
package main

import (
	"context"
	"os"

	"pscku/internal/app"
)

func main() {
	os.Exit(app.RunMain(context.Background(), os.Args[1:]))
}
