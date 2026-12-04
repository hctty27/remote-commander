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
 "unicode"
 "unicode/utf8"
)

// TokenReport intentionally excludes access tokens, client credentials, account
// identifiers and raw provider responses.
type TokenReport struct {
 Active bool `json:"active"`
 IssuerMatches bool `json:"issuer_matches"`
 AudienceMatches bool `json:"audience_matches"`
 SubjectPresent bool `json:"subject_present"`
 ScopeGranted bool `json:"scope_granted"`
 TimeValid bool `json:"time_valid"`
}
func CheckToken(ctx context.Context,issuer,endpoint,resource,scope,clientID,secret,token string)(TokenReport,error){
 return checkToken(ctx,issuer,endpoint,resource,scope,clientID,secret,token,nil)
}
func checkToken(ctx context.Context,issuer,endpoint,resource,scope,clientID,secret,token string,transport http.RoundTripper)(TokenReport,error){
 var report TokenReport
 for _,raw:=range []string{issuer,endpoint,resource}{if _,err:=httpsURL(raw);err!=nil{return report,errors.New("invalid trusted issuer, introspection endpoint or resource")}}
 if clientID==""||secret==""||token==""||len(token)>8192||strings.IndexFunc(token,unicode.IsSpace)>=0||strings.IndexFunc(token,unicode.IsControl)>=0||len(strings.Fields(scope))!=1||strings.TrimSpace(scope)!=scope{return report,errors.New("invalid or missing probe inputs")}
 ctx,cancel:=context.WithTimeout(ctx,10*time.Second);defer cancel()
 client:=&http.Client{Transport:transport,Timeout:5*time.Second,CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}}
 form:=url.Values{"token":{token},"token_type_hint":{"access_token"}}
 req,err:=http.NewRequestWithContext(ctx,http.MethodPost,endpoint,strings.NewReader(form.Encode()));if err!=nil{return report,errors.New("unable to construct introspection request")}
 req.Header.Set("Content-Type","application/x-www-form-urlencoded")
 req.Header.Set("Accept","application/json")
 req.SetBasicAuth(url.QueryEscape(clientID),url.QueryEscape(secret))
 resp,err:=client.Do(req);if err!=nil{return report,errors.New("introspection request failed")}
 defer resp.Body.Close()
 if resp.StatusCode!=200{return report,fmt.Errorf("introspection HTTP %d",resp.StatusCode)}
 body,err:=io.ReadAll(io.LimitReader(resp.Body,65537));if err!=nil||len(body)>65536{return report,errors.New("invalid introspection response size")}
 var c struct{
  Active bool `json:"active"`
  Issuer string `json:"iss"`
  Audience json.RawMessage `json:"aud"`
  Subject string `json:"sub"`
  Scope string `json:"scope"`
  Expires int64 `json:"exp"`
  NotBefore int64 `json:"nbf"`
 }
 if err=json.Unmarshal(body,&c);err!=nil{return report,errors.New("invalid introspection response")}
 var audience []string
 if json.Unmarshal(c.Audience,&audience)!=nil{
  var single string
  if json.Unmarshal(c.Audience,&single)==nil{audience=[]string{single}}
 }
 now:=time.Now().Unix()
 report=TokenReport{
  Active:c.Active,IssuerMatches:c.Issuer==issuer,AudienceMatches:slices.Contains(audience,resource),
  SubjectPresent:c.Subject!=""&&len(c.Subject)<=255&&utf8.ValidString(c.Subject)&&strings.TrimSpace(c.Subject)==c.Subject&&strings.IndexFunc(c.Subject,unicode.IsControl)<0,
  ScopeGranted:slices.Contains(strings.Fields(c.Scope),scope),TimeValid:c.Expires>now&&c.NotBefore<=now,
 }
 if !report.Active||!report.IssuerMatches||!report.AudienceMatches||!report.SubjectPresent||!report.ScopeGranted||!report.TimeValid{return report,errors.New("token does not satisfy resource authorization policy")}
 return report,nil
}
