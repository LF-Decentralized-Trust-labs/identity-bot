package devicekind

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A sealed image's service unit is written by the image's build script. The
// core never works out its own kind of device, so the unit must say it, or a
// fresh instance starts as a front end only and one that holds a seed does not
// start at all.
func TestASealedImageDeclaresAMachine(t *testing.T) {
	script, err := os.ReadFile(filepath.Join("..", "..", "tools", "sealed-image", "build-sealed-image.sh"))
	if err != nil {
		t.Fatal(err)
	}
	want := "Environment=" + EnvVar + "=" + string(Machine)
	n := 0
	for _, line := range strings.Split(string(script), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "Environment="+EnvVar+"=") {
			n++
			if strings.TrimSpace(line) != want {
				t.Errorf("the sealed image's unit declares %q, not %q", strings.TrimSpace(line), want)
			}
		}
	}
	if n != 1 {
		t.Fatalf("the sealed image's unit declares its kind of device %d times, not once", n)
	}
}
