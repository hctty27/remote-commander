package server

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"unicode"

	"github.com/hctty27/remote-commander/internal/device"
	"github.com/hctty27/remote-commander/internal/store"
)

type accountContextKey struct{}
type accountIdentity struct { Issuer, Subject string }

type accessStore interface {
	ListGrantedDevices(context.Context,string,string) ([]device.Device,error)
	GrantDeviceRead(context.Context,string,string,string) error
	RevokeDeviceRead(context.Context,string,string,string) error
}

func validSubject(subject string) bool {
	return subject != "" && len(subject) <= 255 && strings.TrimSpace(subject)==subject && strings.IndexFunc(subject,unicode.IsControl)==-1
}

func (s *Server) visibleDevices(ctx context.Context) ([]device.Device,error) {
	if s.cfg.OAuthIssuer == "" { return s.devices.List(ctx) }
	account, ok := ctx.Value(accountContextKey{}).(accountIdentity)
	if !ok || account.Issuer != s.cfg.OAuthIssuer || !validSubject(account.Subject) {
		return nil, errors.New("account authorization required")
	}
	access, ok := s.persistence.(accessStore)
	if !ok { return nil, errors.New("account access store unavailable") }
	return access.ListGrantedDevices(ctx,account.Issuer,account.Subject)
}

func (s *Server) visibleDevice(ctx context.Context, id string) (device.Device,bool,error) {
	if s.cfg.OAuthIssuer == "" { return s.devices.Get(ctx,id) }
	devices,err:=s.visibleDevices(ctx)
	if err!=nil{return device.Device{},false,err}
	for _,d:=range devices { if d.ID==id{return d,true,nil} }
	return device.Device{},false,nil
}

type grantRequest struct {
	Subject string `json:"subject"`
	DeviceID string `json:"device_id"`
}

func (s *Server) handleAccessGrants(w http.ResponseWriter,r *http.Request) {
	if r.Method!=http.MethodPut && r.Method!=http.MethodDelete {
		w.Header().Set("Allow","PUT, DELETE")
		http.Error(w,"method not allowed",405);return
	}
	access,ok:=s.persistence.(accessStore)
	if !ok || s.cfg.OAuthIssuer=="" {
		http.Error(w,"account access store unavailable",503);return
	}
	var input grantRequest
	if err:=decodeJSON(w,r,&input,4096);err!=nil || !validSubject(input.Subject) || !pairingDeviceIDPattern.MatchString(input.DeviceID) {
		http.Error(w,"invalid subject or device_id",400);return
	}
	var err error
	if r.Method==http.MethodPut {err=access.GrantDeviceRead(r.Context(),s.cfg.OAuthIssuer,input.Subject,input.DeviceID)} else {
		err=access.RevokeDeviceRead(r.Context(),s.cfg.OAuthIssuer,input.Subject,input.DeviceID)
	}
	if errors.Is(err,store.ErrDeviceNotFound){http.Error(w,"active device not found",404);return}
	if err!=nil{http.Error(w,"unable to update device grant",503);return}
	w.WriteHeader(http.StatusNoContent)
}
