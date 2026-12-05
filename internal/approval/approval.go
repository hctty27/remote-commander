// Package approval models a single-use, explicitly reviewed operation.
// It does not dispatch commands and is not a production authorization store.
package approval

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"hash"
	"sync"
	"time"
)

var ErrInvalid = errors.New("invalid approval request")
var ErrDenied = errors.New("approval missing, expired, already decided, consumed or mismatched")

type Operation struct {
	Issuer string
	Subject string
	DeviceID string
	DeviceGeneration string
	Kind string
	Arguments []byte
}

type State string
const (
	Pending State = "pending"
	Approved State = "approved"
	Rejected State = "rejected"
	Consumed State = "consumed"
)

type Request struct {
	mu sync.Mutex
	digest [32]byte
	state State
	expires time.Time
	reviewer string
}

// New binds all exact operation bytes, including target generation. The
// caller must authenticate the account and validate tool arguments separately.
func New(op Operation,now time.Time,ttl time.Duration)(*Request,error){
	if op.Issuer==""||op.Subject==""||op.DeviceID==""||op.DeviceGeneration==""||op.Kind==""||len(op.Arguments)>64<<10||ttl<=0||ttl>10*time.Minute{return nil,ErrInvalid}
	return &Request{digest:digest(op),state:Pending,expires:now.Add(ttl)},nil
}
// Fingerprint validates the exact reviewed operation.
func Fingerprint(op Operation)([32]byte,error){
 if op.Issuer==""||len(op.Issuer)>2048||op.Subject==""||len(op.Subject)>255||op.DeviceID==""||len(op.DeviceID)>64||op.DeviceGeneration==""||len(op.DeviceGeneration)>256||op.Kind==""||len(op.Kind)>128||len(op.Arguments)>64<<10{return [32]byte{},ErrInvalid}
 return digest(op),nil
}
func digest(op Operation)[32]byte{
	h:=sha256.New()
	for _,value:=range [][]byte{[]byte("remote-commander/approval/v1"),[]byte(op.Issuer),[]byte(op.Subject),[]byte(op.DeviceID),[]byte(op.DeviceGeneration),[]byte(op.Kind),op.Arguments}{field(h,value)}
	var result [32]byte;copy(result[:],h.Sum(nil));return result
}
func field(h hash.Hash,value []byte){
	var length [8]byte;binary.BigEndian.PutUint64(length[:],uint64(len(value)));_,_=h.Write(length[:]);_,_=h.Write(value)
}

// Decide requires the caller to have authenticated and authorized the reviewer.
// The exact operation must be presented for review before calling Decide.
func(r *Request)Decide(op Operation,reviewer string,allow bool,now time.Time)error{
	r.mu.Lock();defer r.mu.Unlock()
	if reviewer==""||r.state!=Pending||!now.Before(r.expires)||r.digest!=digest(op){return ErrDenied}
	r.reviewer=reviewer
	if allow{r.state=Approved}else{r.state=Rejected};return nil
}

// Consume checks exact binding and transitions once. Future dispatch must
// additionally recheck account permissions and device generation atomically.
func(r *Request)Consume(op Operation,now time.Time)error{
	r.mu.Lock();defer r.mu.Unlock()
	if r.state!=Approved||!now.Before(r.expires)||r.digest!=digest(op){return ErrDenied}
	r.state=Consumed;return nil
}
func(r *Request)State(now time.Time)State{
	r.mu.Lock();defer r.mu.Unlock()
	if (r.state==Pending||r.state==Approved)&&!now.Before(r.expires){return State("expired")}
	return r.state
}
