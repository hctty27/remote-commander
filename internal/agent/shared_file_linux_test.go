//go:build linux

package agent

import (
 "os"
 "path/filepath"
 "strings"
 "testing"
 "golang.org/x/sys/unix"
 "github.com/hctty27/remote-commander/internal/protocol"
)
func TestReadSharedText(t *testing.T){
 dir:=t.TempDir();outside:=filepath.Join(t.TempDir(),"outside.txt")
 for name,content:=range map[string]string{"ok.txt":"hello\n世界","big.txt":strings.Repeat("x",protocol.MaxSharedFileBytes+1),"binary.txt":"a\x00b",".hidden":"hidden"}{if err:=os.WriteFile(filepath.Join(dir,name),[]byte(content),0600);err!=nil{t.Fatal(err)}}
 if err:=os.WriteFile(outside,[]byte("private"),0600);err!=nil{t.Fatal(err)}
 if err:=os.Symlink(outside,filepath.Join(dir,"link.txt"));err!=nil{t.Fatal(err)}
 if err:=os.Link(outside,filepath.Join(dir,"hard.txt"));err!=nil{t.Fatal(err)}
 if err:=unix.Mkfifo(filepath.Join(dir,"fifo"),0600);err!=nil{t.Fatal(err)}
 if err:=os.Mkdir(filepath.Join(dir,"sub"),0700);err!=nil{t.Fatal(err)}
 for _,name:=range []string{"../outside.txt","/etc/passwd","sub/file","a\\b","link.txt","hard.txt","fifo","sub",".hidden","big.txt","binary.txt","missing"}{if _,err:=readSharedText(dir,name);err==nil{t.Fatalf("accepted %q",name)}}
 if text,err:=readSharedText(dir,"ok.txt");err!=nil||text!="hello\n世界"{t.Fatalf("valid file: %q %v",text,err)}
 req:=protocol.RPCRequest{ID:"0123456789abcdef0123456789abcdef",Method:protocol.MethodSharedFile,Name:"ok.txt"}
 if r:=localRPC(Config{},req);r.Error!="unsupported_method"{t.Fatal("default opt-out failed")}
 if r:=localRPC(Config{FileReadDirectory:dir},req);!r.Matches(req.Method)||r.File==nil||r.File.Name!=req.Name{t.Fatal("RPC result invalid")}
}
