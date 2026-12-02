package view

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/tabhishekpaul/storeboard/internal/jsonx"
)

// sortedAttrs renders attributes as "key=value" chips in key order.
func sortedAttrs(attrs map[string]any) []string {
	out := make([]string, 0, len(attrs))
	for _, k := range slices.Sorted(maps.Keys(attrs)) {
		out = append(out, k+"="+attrValue(attrs[k]))
	}
	return out
}

func attrValue(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case []any:
		parts := make([]string, len(x))
		for i, e := range x {
			parts[i] = attrValue(e)
		}
		return strings.Join(parts, "|")
	case nil:
		return "null"
	case float64, bool:
		return fmt.Sprint(x)
	}
	return jsonx.MustString(v)
}
