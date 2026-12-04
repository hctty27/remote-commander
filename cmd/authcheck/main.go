package main

import (
 "context"
 "encoding/json"
 "flag"
 "fmt"
 "os"
 "github.com/hctty27/remote-commander/internal/authcheck"
)

func main(){
 issuer:=flag.String("issuer",os.Getenv("OAUTH_ISSUER"),"trusted HTTPS authorization server issuer")
 introspection:=flag.String("introspection",os.Getenv("OAUTH_INTROSPECTION_URL"),"expected HTTPS introspection endpoint")
 flag.Parse()
 result,err:=authcheck.Check(context.Background(),*issuer,*introspection)
 if err!=nil{fmt.Fprintln(os.Stderr,"OAuth discovery preflight failed:",err);os.Exit(1)}
 encoder:=json.NewEncoder(os.Stdout);encoder.SetIndent("","  ")
 if err:=encoder.Encode(result);err!=nil{fmt.Fprintln(os.Stderr,"Unable to write report:",err);os.Exit(1)}
}
