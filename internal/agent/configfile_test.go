package agent

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestSaveAndLoadCredentials(t *testing.T) {
	root := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", root)
	t.Setenv("APPDATA", root)
	t.Setenv("HOME", root)

	want := SavedCredentials{
		ServerURL: "https://remote-commander.hcsi.cc",
		DeviceID: "work-win",
		Token: "device-token-with-at-least-32-characters",
	}
	path, err := SaveCredentials(want)
	if err != nil {
		t.Fatalf("save credentials: %v", err)
	}
	got, err := LoadCredentials()
	if err != nil {
		t.Fatalf("load credentials: %v", err)
	}
	if got != want {
		t.Fatalf("loaded credentials differ: got %+v, want %+v", got, want)
	}

	want.Token = "replacement-device-token-with-at-least-32-characters"
	if _, err := SaveCredentials(want); err != nil {
		t.Fatalf("replace saved credentials: %v", err)
	}
	got, err = LoadCredentials()
	if err != nil || got != want {
		t.Fatalf("expected replaced credentials to load: got %+v err=%v", got, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat credential file: %v", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
		t.Fatalf("expected credential file mode 0600, got %o", info.Mode().Perm())
	}
	if filepath.Dir(path) == "" {
		t.Fatal("credential path should be absolute")
	}
}
