package main

import (
 "context"
 "encoding/json"
 "flag"
 "fmt"
 "io"
 "strings"
 "os"
 "github.com/hctty27/remote-commander/internal/authcheck"
)

func main(){
 issuer:=flag.String("issuer",os.Getenv("OAUTH_ISSUER"),"trusted HTTPS authorization server issuer")
 introspection:=flag.String("introspection",os.Getenv("OAUTH_INTROSPECTION_URL"),"expected HTTPS introspection endpoint")
 tokenProbe:=flag.Bool("token-stdin",false,"optionally validate an access token read from stdin after discovery passes")
 resource:=flag.String("resource","","exact protected resource URL for token probe")
 scope:=flag.String("scope","devices:read","required token scope")
 flag.Parse()
 result,err:=authcheck.Check(context.Background(),*issuer,*introspection)
 if err!=nil{fmt.Fprintln(os.Stderr,"OAuth discovery preflight failed:",err);os.Exit(1)}
 encoder:=json.NewEncoder(os.Stdout);encoder.SetIndent("","  ")
 if err:=encoder.Encode(result);err!=nil{fmt.Fprintln(os.Stderr,"Unable to write report:",err);os.Exit(1)}
 if *tokenProbe{
  raw,err:=io.ReadAll(io.LimitReader(os.Stdin,8195));if err!=nil||len(raw)>8194{fmt.Fprintln(os.Stderr,"Invalid token input");os.Exit(1)}
  token:=strings.TrimSpace(string(raw))
  report,err:=authcheck.CheckToken(context.Background(),*issuer,*introspection,*resource,*scope,os.Getenv("OAUTH_INTROSPECTION_CLIENT_ID"),os.Getenv("OAUTH_INTROSPECTION_CLIENT_SECRET"),token)
  if encodeErr:=encoder.Encode(report);encodeErr!=nil{fmt.Fprintln(os.Stderr,"Unable to write token report");os.Exit(1)}
  if err!=nil{fmt.Fprintln(os.Stderr,"OAuth token preflight failed:",err);os.Exit(1)}
 }
}
