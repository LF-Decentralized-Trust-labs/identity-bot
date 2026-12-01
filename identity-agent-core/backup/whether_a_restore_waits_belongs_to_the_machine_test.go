package backup

import "testing"

// Whether a restore waits before it may be finished is the setting of the
// Identity Agent it is set on. A backup never carries it, and a restore never
// writes one back, even from an archive made before this rule that carries it.
func TestWhetherARestoreWaitsIsNotCarriedOrRestored(t *testing.T) {
	for _, f := range []string{"restore_wait.json", "restore_wait.json.tmp-123456"} {
		if skipReason(f) == "" {
			t.Errorf("%s is carried into archives", f)
		}
	}
	files, skipped, err := FilesToRestore(map[string][]byte{"file:restore_wait.json": []byte(`{"wait":false}`)})
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 0 || len(skipped) != 1 || skipped[0].Path != "restore_wait.json" {
		t.Fatalf("a restore would write the setting back: %+v, skipped %+v", files, skipped)
	}
}
