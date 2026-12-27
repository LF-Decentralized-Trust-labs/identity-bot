//go:build darwin && !ios

package computerform

import (
	"context"
	"os/exec"
	"time"
)

func look() string {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	ask := exec.CommandContext(ctx, "/usr/bin/pmset", "-g", "batt")
	ask.Env = []string{} // the core's may hold what is nobody else's
	printed, err := ask.Output()
	if err != nil {
		return ""
	}
	return ofPowerSources(string(printed))
}
