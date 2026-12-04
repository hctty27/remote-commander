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

func TestExplicitCredentialsPath(t *testing.T) {
	path:=filepath.Join(t.TempDir(),"state","agent.json")
	t.Setenv("AGENT_CONFIG_PATH",path)
	want:=SavedCredentials{ServerURL:"https://remote-commander.hcsi.cc",DeviceID:"service-test",Token:"device-token-with-at-least-32-characters"}
	got,err:=SaveCredentials(want)
	if err!=nil || got!=path{t.Fatalf("save at explicit path: %q %v",got,err)}
	loaded,err:=LoadCredentials()
	if err!=nil || loaded!=want{t.Fatal("explicit credentials did not round trip")}
	t.Setenv("AGENT_CONFIG_PATH","relative/agent.json")
	if _,err:=CredentialsPath();err==nil{t.Fatal("relative credential path accepted")}
}
