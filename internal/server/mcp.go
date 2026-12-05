package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/modelcontextprotocol/go-sdk/mcp"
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
