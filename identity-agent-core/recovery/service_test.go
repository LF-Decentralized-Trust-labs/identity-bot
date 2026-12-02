package recovery

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"identity-agent-core/authprovider"
	"identity-agent-core/backup"
)

func TestRetrieveFromBackupOnlyDevice(t *testing.T) {
	dir := t.TempDir()
	backupSvc := backup.NewService(dir, nil)

	// A machine holds an archive for somebody else only after it has offered
	// to, and only under something that is actually an identifier. Both were
	// added when the receiving path was found accepting from any host that
	// could reach it, into a caller-chosen directory. What this test is about —
	// retrieving an opaque archive from a backup-only device — is unchanged.
	owner := "E" + strings.Repeat("A", 43)
	cfg, err := backupSvc.ConfigStore.LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Offer = backup.Offer{Accepting: true, AcceptingNewIdentities: true, ReserveBytes: 1024}
	if err := backupSvc.ConfigStore.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}

	raw := []byte{0x49, 0x41, 0x42, 0x31, 0x00, 0x01}
	path, err := backupSvc.ReceiveArchive(owner, raw)
	if err != nil {
		t.Fatal(err)
	}
	_ = path

	svc := aServiceOnAPersonsDevice(dir, nil, backupSvc)
	resp, err := svc.Retrieve(RetrieveRequest{
		Source:      SourceBackupOnlyDevice,
		IdentityAID: owner,
	})
	if err != nil {
		t.Fatal(err)
	}
	if resp.SizeBytes != len(raw) {
		t.Fatalf("size %d", resp.SizeBytes)
	}
}

func TestRetrieveFromLocalFile(t *testing.T) {
	dir := t.TempDir()
	// Local retrieval reads the export directory and nothing else. It used to
	// read any absolute path it was handed and return the bytes, which made it
	// a general file-read rather than a way to fetch a backup.
	if err := os.MkdirAll(filepath.Join(dir, "exports"), 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "exports", "20260819-120000.iab")
	// A real archive: local retrieval requires the bytes to BE one, which is
	// what stops it handing back any file it is pointed at.
	payload := buildTestArchive(t, testMnemonic, nil)
	if err := os.WriteFile(path, payload, 0600); err != nil {
		t.Fatal(err)
	}

	svc := aServiceOnAPersonsDevice(dir, nil, nil)
	resp, err := svc.Retrieve(RetrieveRequest{
		Source:    SourceLocalFile,
		LocalPath: path,
	})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Source != SourceLocalFile {
		t.Fatalf("source %s", resp.Source)
	}
}

func TestRetrieveFromCloudStub(t *testing.T) {
	svc := aServiceOnAPersonsDevice(t.TempDir(), nil, nil)
	_, err := svc.Retrieve(RetrieveRequest{Source: SourceCloud, CloudRef: "s3://bucket/key"})
	if err == nil {
		t.Fatal("cloud retrieve stub must error")
	}
}

// The placeholder that logs a person in on a device (the apps', while no real
// provider exists) is for that and nothing else. A recovery must still see an
// unmeasured result, or it would shorten a waiting period and satisfy a
// recovery's required level.
func TestRecoveryStillSeesAnUnmeasuredAuthenticator(t *testing.T) {
	svc := aServiceOnAPersonsDevice(t.TempDir(), nil, nil)
	got := authprovider.Of(svc.Authenticator)
	if got.Measured || got.Level != authprovider.LevelUnknown || got.Score != 0 {
		t.Fatalf("recovery's authenticator answered %+v, want unmeasured", got)
	}
	if g, ok := svc.AuthProvider.(FromAuthProvider); ok && authprovider.Of(g.Provider).Measured {
		t.Fatal("the recovery waiting-period gate was measured")
	}
}
