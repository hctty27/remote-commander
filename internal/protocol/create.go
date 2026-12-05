package protocol

import (
 "crypto/sha256"
 "encoding/hex"
 "strings"
 "unicode"
 "time"
)
const MethodFileCreate="file.create"
type FileCreateRequest struct{
 Name string `json:"name"`
 Text string `json:"text"`
 DeadlineMillis int64 `json:"deadline_millis"`
}
type FileCreationReceipt struct{
 Name string `json:"name"`
 Bytes int `json:"bytes"`
 SHA256 string `json:"sha256"`
}
func ValidCreateText(name,text string)bool{
 if !ValidSharedFileName(name)||!strings.HasSuffix(strings.ToLower(name),".txt")||!ValidSharedText(text){return false}
 for _,r:=range name+text{if unicode.Is(unicode.Cf,r)||r=='\u2028'||r=='\u2029'{return false}}
 return true
}
func(r FileCreateRequest)valid()bool{return r.DeadlineMillis>0&&ValidCreateText(r.Name,r.Text)}
func(r FileCreateRequest)Live(now time.Time)bool{
 return r.valid()&&r.DeadlineMillis>now.UnixMilli()&&r.DeadlineMillis<=now.Add(20*time.Second).UnixMilli()
}
func TextSHA256(text string)string{h:=sha256.Sum256([]byte(text));return hex.EncodeToString(h[:])}
func(r FileCreationReceipt)valid()bool{
 if !ValidCreateText(r.Name,"")||r.Bytes<0||r.Bytes>MaxSharedFileBytes||len(r.SHA256)!=64{return false}
 _,err:=hex.DecodeString(r.SHA256);return err==nil
}
