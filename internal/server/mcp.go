package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/hctty27/remote-commander/internal/protocol"
)

type listDevicesParams struct{}

type getDeviceStatusParams struct {
	DeviceID string `json:"device_id" jsonschema:"Stable device identifier, for example work-win"`
}

type runtimeReadParams struct {
 DeviceID string `json:"device_id" jsonschema:"Stable device identifier"`
 ApprovalID string `json:"approval_id,omitempty" jsonschema:"Single-use approval ID when runtime approval is required"`
}
type runtimeApprovalParams struct { ApprovalID string `json:"approval_id" jsonschema:"Approval ID belonging to current account"` }
type readSharedFileParams struct {
 DeviceID string `json:"device_id" jsonschema:"Stable device identifier"`
 Name string `json:"name" jsonschema:"Single visible file name in locally configured text read directory; no path"`
}
type createFileParams struct {
 DeviceID string `json:"device_id" jsonschema:"Authorized device identifier"`
 Name string `json:"name" jsonschema:"New visible .txt filename only; no path"`
 Text string `json:"text" jsonschema:"Exact UTF-8 text, maximum 8192 bytes"`
}
type treePathParams struct {
 DeviceID string `json:"device_id" jsonschema:"Authorized device identifier"`
 Path string `json:"path,omitempty" jsonschema:"Slash-separated relative path within the explicitly configured tree; empty means root for listing or search"`
}
type treeSearchParams struct {
 DeviceID string `json:"device_id" jsonschema:"Authorized device identifier"`
 Path string `json:"path,omitempty" jsonschema:"Relative starting directory; empty means root"`
 Query string `json:"query" jsonschema:"Literal case-insensitive substring, maximum 128 bytes; no regex"`
}
type searchSharedDirectoryParams struct {
 DeviceID string `json:"device_id" jsonschema:"Stable device identifier"`
 Query string `json:"query" jsonschema:"Case-insensitive filename fragment, not a path"`
}

func (s *Server) newMCPHandler() http.Handler {
	mcpServer := mcp.NewServer(&mcp.Implementation{
		Name:    "remote-commander",
		Version: "0.2.0-dev",
	}, nil)

	mcp.AddTool(mcpServer, &mcp.Tool{
		Name:        "list_devices",
		Description: "List paired devices authorized for the current account and their connection status. This tool is read-only.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, params *listDevicesParams) (*mcp.CallToolResult, any, error) {
		devices, err := s.visibleDevices(ctx)
		outcome:="success";if err!=nil{outcome="error"}
		if auditErr:=s.auditRead(ctx,"mcp.list_devices","",outcome);auditErr!=nil{return nil,nil,fmt.Errorf("audit unavailable")}
		if err != nil {
			return nil, nil, fmt.Errorf("list devices: %w", err)
		}
		return jsonToolResult(devices)
	})

	mcp.AddTool(mcpServer, &mcp.Tool{
		Name:        "get_device_status",
		Description: "Get the status and metadata of one device authorized for the current account. This tool is read-only.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, params *getDeviceStatusParams) (*mcp.CallToolResult, any, error) {
		if params == nil || params.DeviceID == "" {
			return nil, nil, fmt.Errorf("device_id is required")
		}
		d, ok, err := s.visibleDevice(ctx, params.DeviceID)
		outcome:="success";if err!=nil{outcome="error"}else if !ok{outcome="denied"}
		if auditErr:=s.auditRead(ctx,"mcp.get_device_status",params.DeviceID,outcome);auditErr!=nil{return nil,nil,fmt.Errorf("audit unavailable")}
		if err != nil {
			return nil, nil, fmt.Errorf("get device: %w", err)
		}
		if !ok {
			return nil, nil, fmt.Errorf("device %q is not registered", params.DeviceID)
		}
		return jsonToolResult(d)
	})

	mcp.AddTool(mcpServer,&mcp.Tool{
		Name:"get_system_info",
		Description:"Read limited Go runtime information from an explicitly enabled, authorized device: OS, architecture, logical CPU count, Go version and available aggregate CPU, memory, system-volume and uptime counters. OAuth required.",
	},func(ctx context.Context,req *mcp.CallToolRequest,params *runtimeReadParams)(*mcp.CallToolResult,any,error){
		if params==nil{return nil,nil,fmt.Errorf("device_id is required")}
		info,err:=s.runtimeInfoWithApproval(ctx,params.DeviceID,params.ApprovalID)
		if err!=nil{return nil,nil,err}
		return jsonToolResult(info)
	})
	if s.cfg.RuntimeApprovalRequired {
	 mcp.AddTool(mcpServer,&mcp.Tool{Name:"request_runtime_approval",Description:"Request human approval for one system information read on the authorized device. This does not execute the operation."},func(ctx context.Context,req *mcp.CallToolRequest,params *getDeviceStatusParams)(*mcp.CallToolResult,any,error){
	  if params==nil{return nil,nil,fmt.Errorf("device_id is required")}
	  record,err:=s.requestRuntimeApproval(ctx,params.DeviceID);if err!=nil{return nil,nil,err};return jsonToolResult(record)
	 })
	 mcp.AddTool(mcpServer,&mcp.Tool{Name:"get_runtime_approval",Description:"Check your own system information approval status. Does not execute the operation."},func(ctx context.Context,req *mcp.CallToolRequest,params *runtimeApprovalParams)(*mcp.CallToolResult,any,error){
	  if params==nil{return nil,nil,fmt.Errorf("approval_id is required")}
	  record,err:=s.ownRuntimeApproval(ctx,params.ApprovalID);if err!=nil{return nil,nil,err};return jsonToolResult(record)
	 })
	}
	mcp.AddTool(mcpServer,&mcp.Tool{
		Name:"list_shared_directory",
		Description:"List a bounded set of names in the single locally configured shared directory. Requires OAuth files:catalog scope and device grant. Includes optional size and modification time metadata. No paths, file contents, recursion or writes.",
	},func(ctx context.Context,req *mcp.CallToolRequest,params *getDeviceStatusParams)(*mcp.CallToolResult,any,error){
		if params==nil{return nil,nil,fmt.Errorf("device_id is required")}
		catalog,err:=s.sharedCatalog(ctx,params.DeviceID)
		if err!=nil{return nil,nil,err}
		return jsonToolResult(catalog)
	})
	mcp.AddTool(mcpServer,&mcp.Tool{
		Name:"search_shared_directory",
		Description:"Find immediate shared-directory names by a case-insensitive literal substring. Requires OAuth files:catalog scope and device grant. Searches only the bounded catalog; truncated results are not exhaustive. No recursion, file contents, paths or writes.",
	},func(ctx context.Context,req *mcp.CallToolRequest,params *searchSharedDirectoryParams)(*mcp.CallToolResult,any,error){
		if params==nil{return nil,nil,fmt.Errorf("device_id and query are required")}
		catalog,err:=s.searchSharedDirectory(ctx,params.DeviceID,params.Query)
		if err!=nil{return nil,nil,err}
		return jsonToolResult(catalog)
	})
	mcp.AddTool(mcpServer,&mcp.Tool{Name:"read_shared_file",Description:"Read one UTF-8 text file of at most 8 KiB from a separately configured local Linux or Windows Agent directory. Requires OAuth files:read and device file:read grant. Single visible name only; no paths, links, special files or writes."},func(ctx context.Context,req *mcp.CallToolRequest,params *readSharedFileParams)(*mcp.CallToolResult,any,error){
  if params==nil{return nil,nil,fmt.Errorf("device_id and name are required")}
  file,err:=s.readSharedFile(ctx,params.DeviceID,params.Name);if err!=nil{return nil,nil,err};return jsonToolResult(file)
 })
	mcp.AddTool(mcpServer,&mcp.Tool{Name:"list_directory",Description:"List immediate verified relative paths within an explicitly enabled Linux/Windows shared tree. Requires files:tree scope and tree:read grant. Bounded to 100 scanned entries; no writes."},func(ctx context.Context,req *mcp.CallToolRequest,p *treePathParams)(*mcp.CallToolResult,any,error){
 if p==nil{return nil,nil,fmt.Errorf("parameters required")};r,e:=s.sharedTreeRPC(ctx,p.DeviceID,protocol.MethodTreeList,p.Path,"","mcp.list_directory");if e!=nil{return nil,nil,e};return jsonToolResult(r.Tree)
 })
 mcp.AddTool(mcpServer,&mcp.Tool{Name:"read_file",Description:"Read complete UTF-8 text up to 8 KiB via a relative path in the explicitly enabled tree. Requires files:tree scope and tree:read grant. No binary, links, special files or writes."},func(ctx context.Context,req *mcp.CallToolRequest,p *treePathParams)(*mcp.CallToolResult,any,error){
 if p==nil{return nil,nil,fmt.Errorf("parameters required")};r,e:=s.sharedTreeRPC(ctx,p.DeviceID,protocol.MethodTreeRead,p.Path,"","mcp.read_file");if e!=nil{return nil,nil,e};return jsonToolResult(r.File)
 })
 mcp.AddTool(mcpServer,&mcp.Tool{Name:"search_files",Description:"Bounded recursive case-insensitive literal filename search within an explicitly enabled shared tree. Requires files:tree scope and tree:read grant. Truncated results are not exhaustive."},func(ctx context.Context,req *mcp.CallToolRequest,p *treeSearchParams)(*mcp.CallToolResult,any,error){
 if p==nil{return nil,nil,fmt.Errorf("parameters required")};r,e:=s.sharedTreeRPC(ctx,p.DeviceID,protocol.MethodTreeFind,p.Path,p.Query,"mcp.search_files");if e!=nil{return nil,nil,e};return jsonToolResult(r.Tree)
 })
 mcp.AddTool(mcpServer,&mcp.Tool{Name:"search_file_contents",Description:"Bounded recursive literal text search in the explicitly enabled tree; returns matching relative paths only. At most 16 small text reads and 100 entries. Requires files:tree scope and tree:read grant. Truncated results are not exhaustive."},func(ctx context.Context,req *mcp.CallToolRequest,p *treeSearchParams)(*mcp.CallToolResult,any,error){
 if p==nil{return nil,nil,fmt.Errorf("parameters required")};r,e:=s.sharedTreeRPC(ctx,p.DeviceID,protocol.MethodTreeSearch,p.Path,p.Query,"mcp.search_file_contents");if e!=nil{return nil,nil,e};return jsonToolResult(r.Tree)
 })
	if s.cfg.FileCreateEnabled {
 mcp.AddTool(mcpServer,&mcp.Tool{Name:"request_create_file",Description:"Request human approval to create a new .txt file in an explicitly configured private Linux Agent directory. Does not write. Requires files:create scope and file:create grant."},func(ctx context.Context,req *mcp.CallToolRequest,p *createFileParams)(*mcp.CallToolResult,any,error){
 if p==nil{return nil,nil,fmt.Errorf("parameters required")};r,e:=s.requestFileCreate(ctx,p.DeviceID,p.Name,p.Text);if e!=nil{return nil,nil,e};return jsonToolResult(r)
 })
 mcp.AddTool(mcpServer,&mcp.Tool{Name:"get_file_create_approval",Description:"Check your own file creation approval status. Consumed means authorized dispatch, not necessarily success."},func(ctx context.Context,req *mcp.CallToolRequest,p *runtimeApprovalParams)(*mcp.CallToolResult,any,error){
 if p==nil{return nil,nil,fmt.Errorf("approval_id required")};r,e:=s.ownFileCreate(ctx,p.ApprovalID);if e!=nil{return nil,nil,e};return jsonToolResult(r)
 })
 mcp.AddTool(mcpServer,&mcp.Tool{Name:"execute_create_file",Description:"Execute the exact reviewed file creation once by approval ID. Never overwrites; no argument substitution or automatic retry. Unknown outcome requires manual inspection."},func(ctx context.Context,req *mcp.CallToolRequest,p *runtimeApprovalParams)(*mcp.CallToolResult,any,error){
 if p==nil{return nil,nil,fmt.Errorf("approval_id required")};r,e:=s.executeFileCreate(ctx,p.ApprovalID);if e!=nil{return nil,nil,e};return jsonToolResult(r)
 })
 }
	return mcp.NewStreamableHTTPHandler(
		func(*http.Request) *mcp.Server { return mcpServer },
		&mcp.StreamableHTTPOptions{
			Stateless:                    true,
			JSONResponse:                 true,
			MaxRequestBodyBytes:          1 << 20,
			PropagateRequestCancellation: true,
		},
	)
}

func jsonToolResult(value any) (*mcp.CallToolResult, any, error) {
	payload, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return nil, nil, fmt.Errorf("encode tool result: %w", err)
	}
	return &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: string(payload)}},
	}, nil, nil
}
