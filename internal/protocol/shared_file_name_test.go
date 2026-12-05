package protocol

import "testing"

func TestSharedFilePortableNames(t *testing.T){
 for _,name:=range []string{"CON","con.txt","NUL","AUX.log","PRN .txt","COM1.txt","LPT9","COM¹","CONIN$","CONOUT$","file.txt:secret","file."," name","name ","../secret","\\server\\share",".hidden"}{
  if ValidSharedFileName(name){t.Errorf("accepted %q",name)}
 }
 for _,name:=range []string{"readme.txt","中文.txt","config.json","COM12.txt","sample log.txt"}{
  if !ValidSharedFileName(name){t.Errorf("rejected %q",name)}
 }
}
