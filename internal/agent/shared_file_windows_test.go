//go:build windows

package agent

import (
 "os"
 "os/exec"
 "path/filepath"
 "strings"
 "testing"

 "golang.org/x/sys/windows"
 "github.com/hctty27/remote-commander/internal/protocol"
)

func TestWindowsReadSharedText(t *testing.T){
 dir:=t.TempDir()
 outsideDir:=t.TempDir()
 outside:=filepath.Join(outsideDir,"outside.txt")
 for name,content:=range map[string]string{"ok.txt":"hello\r\n世界","big.txt":strings.Repeat("x",protocol.MaxSharedFileBytes+1),"binary.txt":"a\x00b","hidden.txt":"hidden"}{
  if err:=os.WriteFile(filepath.Join(dir,name),[]byte(content),0600);err!=nil{t.Fatal(err)}
 }
 if err:=os.WriteFile(outside,[]byte("private"),0600);err!=nil{t.Fatal(err)}
 if err:=os.Link(outside,filepath.Join(dir,"hard.txt"));err!=nil{t.Fatal(err)}
 if err:=os.Mkdir(filepath.Join(dir,"sub"),0700);err!=nil{t.Fatal(err)}
 hidden,err:=windows.UTF16PtrFromString(filepath.Join(dir,"hidden.txt"));if err!=nil{t.Fatal(err)}
 if err=windows.SetFileAttributes(hidden,windows.FILE_ATTRIBUTE_HIDDEN);err!=nil{t.Fatal(err)}
 for _,name:=range []string{"../outside.txt", "C:\\outside.txt","sub/file","ok.txt:stream","NUL","CON.txt","COM1","hard.txt","sub","big.txt","binary.txt","hidden.txt","missing"}{
  if _,err:=readSharedText(dir,name);err==nil{t.Fatalf("accepted %q",name)}
 }
 if text,err:=readSharedText(dir,"ok.txt");err!=nil||text!="hello\r\n世界"{t.Fatalf("valid file: %q %v",text,err)}
 if _,err:=readSharedText(filepath.VolumeName(dir)+"\\","ok.txt");err==nil{t.Fatal("drive root accepted")}
 if _,err:=readSharedText("\\\\server\\share","ok.txt");err==nil{t.Fatal("UNC accepted")}
 req:=protocol.RPCRequest{ID:"0123456789abcdef0123456789abcdef",Method:protocol.MethodSharedFile,Name:"ok.txt"}
 if r:=localRPC(Config{},req);r.Error!="unsupported_method"{t.Fatal("default opt-out failed")}
 if r:=localRPC(Config{FileReadDirectory:dir},req);!r.Matches(req.Method)||r.File==nil||r.File.Text!="hello\r\n世界"{t.Fatal("invalid RPC response")}
 t.Run("symlink",func(t *testing.T){
  if err:=os.Symlink(outside,filepath.Join(dir,"link.txt"));err!=nil{t.Skipf("symlink creation not permitted: %v",err)}
  if _,err:=readSharedText(dir,"link.txt");err==nil{t.Fatal("file symlink accepted")}
 })
 t.Run("hidden directory",func(t *testing.T){
  hiddenDir:=filepath.Join(dir,"private");if err:=os.Mkdir(hiddenDir,0700);err!=nil{t.Fatal(err)}
  if err:=os.WriteFile(filepath.Join(hiddenDir,"secret.txt"),[]byte("private"),0600);err!=nil{t.Fatal(err)}
  name,err:=windows.UTF16PtrFromString(hiddenDir);if err!=nil{t.Fatal(err)}
  if err=windows.SetFileAttributes(name,windows.FILE_ATTRIBUTE_HIDDEN);err!=nil{t.Fatal(err)}
  if _,err:=readTreeText(dir,"private/secret.txt");err==nil{t.Fatal("hidden directory traversed")}
  if _,err:=scanSharedTree(dir,"private","",protocol.MethodTreeList);err==nil{t.Fatal("hidden directory listed")}
 })
 t.Run("junction",func(t *testing.T){
  junction:=filepath.Join(dir,"junction")
  if out,err:=exec.Command("cmd.exe","/d","/c","mklink","/J",junction,outsideDir).CombinedOutput();err!=nil{t.Fatalf("create junction: %v: %s",err,out)}
  defer os.Remove(junction)
  if _,err:=readSharedText(junction,"outside.txt");err==nil{t.Fatal("junction root accepted")}
  if _,err:=readSharedText(dir,"junction");err==nil{t.Fatal("junction leaf accepted")}
  if err:=os.Mkdir(filepath.Join(outsideDir,"nested"),0700);err!=nil{t.Fatal(err)}
  if err:=os.WriteFile(filepath.Join(outsideDir,"nested","outside.txt"),[]byte("private"),0600);err!=nil{t.Fatal(err)}
  if _,err:=readSharedText(filepath.Join(junction,"nested"),"outside.txt");err==nil{t.Fatal("junction ancestor accepted")}
 })
}
