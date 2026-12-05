package server

import (
 "context"
 "errors"
 "net/http"
 "time"
 "github.com/hctty27/remote-commander/internal/store"
)

type capabilityStore interface{
 GrantDeviceCapability(context.Context,string,string,string,string)error
 RevokeDeviceCapability(context.Context,string,string,string,string)error
}
type capabilityQueryStore interface{
 GetDeviceCapabilities(context.Context,string,string,string)(store.DeviceCapabilities,error)
}
type capabilityRequest struct{
 Subject string `json:"subject"`
 DeviceID string `json:"device_id"`
 Capability string `json:"capability"`
}
func(s *Server) handleCapabilityGrants(w http.ResponseWriter,r *http.Request){
 if r.Method==http.MethodGet{s.handleCapabilityLookup(w,r);return}
 if r.Method!=http.MethodPut&&r.Method!=http.MethodDelete{w.Header().Set("Allow","GET, PUT, DELETE");http.Error(w,"method not allowed",405);return}
 p,ok:=s.persistence.(capabilityStore)
 if !ok||s.cfg.OAuthIssuer==""{http.Error(w,"capability store unavailable",503);return}
 var input capabilityRequest
 if err:=decodeJSON(w,r,&input,4096);err!=nil||!validSubject(input.Subject)||!pairingDeviceIDPattern.MatchString(input.DeviceID)||!store.ValidCapability(input.Capability){http.Error(w,"invalid capability grant",400);return}
 var err error
 if r.Method==http.MethodPut{err=p.GrantDeviceCapability(r.Context(),s.cfg.OAuthIssuer,input.Subject,input.DeviceID,input.Capability)}else{err=p.RevokeDeviceCapability(r.Context(),s.cfg.OAuthIssuer,input.Subject,input.DeviceID,input.Capability)}
 if errors.Is(err,store.ErrDeviceNotFound){http.Error(w,"current device read grant required",404);return}
 if err!=nil{http.Error(w,"unable to update capability",503);return}
 w.WriteHeader(http.StatusNoContent)
}

func(s *Server) handleCapabilityLookup(w http.ResponseWriter,r *http.Request){
 p,ok:=s.persistence.(capabilityQueryStore)
 if !ok||s.cfg.OAuthIssuer==""{http.Error(w,"capability store unavailable",503);return}
 query:=r.URL.Query()
 if len(query)!=2||len(query["subject"])!=1||len(query["device_id"])!=1{http.Error(w,"subject and device_id required",400);return}
 subject,id:=query.Get("subject"),query.Get("device_id")
 if !validSubject(subject)||!pairingDeviceIDPattern.MatchString(id){http.Error(w,"invalid subject or device_id",400);return}
 ctx,cancel:=context.WithTimeout(r.Context(),5*time.Second);defer cancel()
 state,err:=p.GetDeviceCapabilities(ctx,s.cfg.OAuthIssuer,subject,id)
 if err!=nil{http.Error(w,"capability lookup unavailable",503);return}
 writeJSON(w,http.StatusOK,state)
}
