// Package authcheck validates a configured, trusted provider's public OAuth
// discovery metadata and optionally checks a separately obtained access token.
// Discovery itself never submits credentials or initiates login.
package authcheck

import (
 "context"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "net/http"
 "net/url"
 "slices"
 "strings"
 "time"
)

type Metadata struct {
 Issuer string `json:"issuer"`
 AuthorizationEndpoint string `json:"authorization_endpoint"`
 TokenEndpoint string `json:"token_endpoint"`
 IntrospectionEndpoint string `json:"introspection_endpoint"`
 RegistrationEndpoint string `json:"registration_endpoint,omitempty"`
 CodeChallengeMethods []string `json:"code_challenge_methods_supported"`
 ResponseTypes []string `json:"response_types_supported"`
 GrantTypes []string `json:"grant_types_supported,omitempty"`
 TokenAuthMethods []string `json:"token_endpoint_auth_methods_supported,omitempty"`
 IntrospectionAuthMethods []string `json:"introspection_endpoint_auth_methods_supported,omitempty"`
 AuthorizationResponseIssuerSupported bool `json:"authorization_response_iss_parameter_supported,omitempty"`
 ClientMetadataSupported bool `json:"client_id_metadata_document_supported,omitempty"`
}

type Report struct {
 DiscoveryURL string `json:"discovery_url"`
 Metadata Metadata `json:"metadata"`
 Warnings []string `json:"warnings"`
}

func httpsURL(raw string)(*url.URL,error){
 u,err:=url.Parse(raw)
 if err!=nil||u.Scheme!="https"||u.Hostname()==""||u.User!=nil||u.Fragment!=""||u.RawQuery!=""||u.ForceQuery||u.Opaque!=""{
  return nil,errors.New("expected absolute HTTPS URL without credentials, query or fragment")
 }
 return u,nil
}

func discoveryURLs(issuer string)([]string,error){
 u,err:=httpsURL(issuer);if err!=nil{return nil,err}
 origin:=u.Scheme+"://"+u.Host
 path:=strings.TrimSuffix(u.EscapedPath(),"/")
 return []string{origin+"/.well-known/oauth-authorization-server"+path,
 origin+"/.well-known/openid-configuration"+path,
 origin+path+"/.well-known/openid-configuration"},nil
}

// Check is an operator-invoked preflight for a trusted issuer, not a general
// URL fetch API. No redirects are followed. Only the issuer is contacted.
// Metadata endpoints are validated as strings, never contacted.
func Check(ctx context.Context,issuer,expectedIntrospection string)(Report,error){
 return check(ctx,issuer,expectedIntrospection,nil)
}

func check(ctx context.Context,issuer,expectedIntrospection string,transport http.RoundTripper)(Report,error){
 var report Report
 urls,err:=discoveryURLs(issuer);if err!=nil{return report,err}
 if _,err=httpsURL(expectedIntrospection);err!=nil{return report,fmt.Errorf("configured introspection endpoint: %w",err)}
 ctx,cancel:=context.WithTimeout(ctx,15*time.Second);defer cancel()
 client:=&http.Client{Transport:transport,Timeout:5*time.Second,CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}}
 for _,location:=range slices.Compact(urls){
  req,err:=http.NewRequestWithContext(ctx,http.MethodGet,location,nil);if err!=nil{return report,err}
  req.Header.Set("Accept","application/json")
  resp,err:=client.Do(req);if err!=nil{return report,fmt.Errorf("discovery request failed: %w",err)}
  if resp.StatusCode==http.StatusNotFound {resp.Body.Close();continue}
  if resp.StatusCode!=http.StatusOK {resp.Body.Close();return report,fmt.Errorf("discovery HTTP %d",resp.StatusCode)}
  data,err:=io.ReadAll(io.LimitReader(resp.Body,(256<<10)+1));resp.Body.Close()
  if err!=nil||len(data)>256<<10{return report,errors.New("invalid discovery response size")}
  var metadata Metadata
  if err=json.Unmarshal(data,&metadata);err!=nil{return report,errors.New("invalid discovery JSON")}
  warnings,err:=validate(metadata,issuer,expectedIntrospection);if err!=nil{return report,err}
  return Report{DiscoveryURL:location,Metadata:metadata,Warnings:warnings},nil
 }
 return report,errors.New("authorization server discovery not found")
}

func validate(m Metadata,issuer,expectedIntrospection string)([]string,error){
 warnings:=make([]string,0)
 if m.Issuer!=issuer{return nil,errors.New("discovery issuer mismatch")}
 for _,endpoint:=range []string{m.AuthorizationEndpoint,m.TokenEndpoint,m.IntrospectionEndpoint}{
  if _,err:=httpsURL(endpoint);err!=nil{return nil,errors.New("missing or invalid authorization, token or introspection endpoint")}
 }
 if m.IntrospectionEndpoint!=expectedIntrospection{return nil,errors.New("configured introspection endpoint does not match discovery")}
 if !slices.Contains(m.CodeChallengeMethods,"S256"){return nil,errors.New("provider does not advertise S256 PKCE")}
 if !slices.Contains(m.ResponseTypes,"code"){return nil,errors.New("provider does not advertise authorization code response")}
 if len(m.GrantTypes)>0&&!slices.Contains(m.GrantTypes,"authorization_code"){return nil,errors.New("provider does not advertise authorization code grant")}
 if len(m.IntrospectionAuthMethods)>0&&!slices.Contains(m.IntrospectionAuthMethods,"client_secret_basic"){return nil,errors.New("provider does not advertise client_secret_basic for introspection")}
 if len(m.IntrospectionAuthMethods)==0{warnings=append(warnings,"Introspection client authentication method not advertised; verify client_secret_basic in a live test.")}
 if m.RegistrationEndpoint!=""{if _,err:=httpsURL(m.RegistrationEndpoint);err!=nil{return nil,errors.New("invalid registration endpoint")}}
 if len(m.TokenAuthMethods)==0{warnings=append(warnings,"Token endpoint authentication methods not advertised; verify the intended client configuration.")}
 if m.ClientMetadataSupported&&!slices.Contains(m.TokenAuthMethods,"none")&&!slices.Contains(m.TokenAuthMethods,"private_key_jwt"){warnings=append(warnings,"CIMD advertised without an authentication method supported by ChatGPT; test a pre-registered client instead.")}
 if !m.AuthorizationResponseIssuerSupported{warnings=append(warnings,"Authorization response issuer identification not advertised; use the exact callback URI provided by the client.")}
 if !m.ClientMetadataSupported&&m.RegistrationEndpoint==""{warnings=append(warnings,"Neither CIMD nor dynamic registration advertised; verify secure pre-registration with each client.")}
 if !slices.Contains(m.GrantTypes,"refresh_token"){warnings=append(warnings,"Refresh grant not explicitly advertised; verify rotation and revocation in live tests.")}
 warnings=append(warnings,"Metadata only: actual client onboarding, token audience, issuer, expiry, scopes, PKCE enforcement and refresh behavior remain unverified.")
 return warnings,nil
}
