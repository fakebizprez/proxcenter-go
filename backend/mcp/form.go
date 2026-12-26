package mcp

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

// offers are the methods this server has, with the form of their parameters.
var offers = map[string]func(json.RawMessage) error{
	"initialize":                       like[sdk.InitializeParams],
	"server/discover":                  like[sdk.DiscoverParams],
	"ping":                             like[sdk.PingParams],
	"notifications/initialized":        like[sdk.InitializedParams],
	"notifications/cancelled":          like[sdk.CancelledParams],
	"notifications/progress":           like[sdk.ProgressNotificationParams],
	"notifications/roots/list_changed": like[sdk.RootsListChangedParams],
	"tools/list":                       like[sdk.ListToolsParams],
	"tools/call":                       like[sdk.CallToolParamsRaw],
}

func like[T any](raw json.RawMessage) error { return json.Unmarshal(raw, new(T)) }

var errNoCall = errors.New("Send one call as a JSON object of the protocol")

// oneCall reads the call in a request, and writes it again for the library. That
// repeats all parameters it cannot read in its error, also a password in them. So
// what is wrong is found here, and said without a value.
func oneCall(body []byte) ([]byte, error) {
	var call struct {
		Version string          `json:"jsonrpc"`
		ID      any             `json:"id,omitempty"`
		Method  string          `json:"method"`
		Params  json.RawMessage `json:"params,omitempty"`
	}
	d := json.NewDecoder(bytes.NewReader(body))
	d.UseNumber()
	if d.Decode(&call) != nil || call.Version != "2.0" || call.Method == "" {
		return nil, errNoCall
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, errNoCall
	}
	switch call.ID.(type) {
	case nil, string, json.Number:
	default:
		return nil, errNoCall
	}
	if form := offers[call.Method]; form == nil {
		// The library says that it is not there, and needs no parameters for that.
		var kept struct {
			Meta map[string]any `json:"_meta,omitempty"`
		}
		_ = json.Unmarshal(call.Params, &kept)
		call.Params, _ = json.Marshal(kept) // cannot fail: it was read from JSON
	} else if call.Params != nil {
		err := form(call.Params)
		if wrong, ok := errors.AsType[*json.UnmarshalTypeError](err); ok && wrong.Field != "" {
			return nil, fmt.Errorf("The parameter %q does not have the right form", wrong.Field)
		}
		if err != nil {
			return nil, errors.New("The parameters do not have the right form")
		}
	}
	return json.Marshal(call)
}
