// Package jsonx holds Storeboard's shared encoding/json/v2 conventions:
// option sets for strict and lenient decoding, and small custom types.
//
// Nothing in Storeboard imports "encoding/json" (v1); golangci-lint's
// depguard enforces this.
package jsonx

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"time"
)

// Strict is for input we own: config files, API request bodies, stored
// policy documents. Unknown fields are errors.
var Strict = json.JoinOptions(json.RejectUnknownMembers(true))

// Lenient is for upstream data we do not control (store APIs, RSS feeds).
var Lenient = json.JoinOptions(json.RejectUnknownMembers(false))

// Duration is a time.Duration that encodes as a Go duration string ("168h").
//
// json/v2 has no default representation for time.Duration, and the `format`
// struct tag is still experimental in Go 1.27, so we define our own.
type Duration time.Duration

// Std returns the value as a time.Duration.
func (d Duration) Std() time.Duration { return time.Duration(d) }

// MarshalJSONTo implements json.MarshalerTo.
func (d Duration) MarshalJSONTo(enc *jsontext.Encoder) error {
	return enc.WriteToken(jsontext.String(time.Duration(d).String()))
}

// UnmarshalJSONFrom implements json.UnmarshalerFrom.
func (d *Duration) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	tok, err := dec.ReadToken()
	if err != nil {
		return err
	}
	if tok.Kind() != '"' {
		return fmt.Errorf("duration: want a string like \"30m\" or \"168h\", got %s", tok.Kind())
	}
	v, err := time.ParseDuration(tok.String())
	if err != nil {
		return err
	}
	*d = Duration(v)
	return nil
}

// Object decodes a JSON object column (e.g. users.attributes) into a map.
// An empty string yields an empty map.
func Object(data string) (map[string]any, error) {
	m := map[string]any{}
	if data == "" {
		return m, nil
	}
	if err := json.Unmarshal([]byte(data), &m); err != nil {
		return nil, err
	}
	return m, nil
}

// MustString marshals v, panicking on error. Only for values that cannot
// fail to encode (maps of strings, slices of strings).
func MustString(v any) string {
	b, err := json.Marshal(v, json.Deterministic(true))
	if err != nil {
		panic(err)
	}
	return string(b)
}
