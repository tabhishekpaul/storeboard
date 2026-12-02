package authz

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"
)

// Condition language
//
// A condition is a JSON object with exactly one operator key, or {} (always
// true). Operands are JSON literals or attribute references: a string that
// starts with "$" ("$subject.team", "$resource.platform", "$env.ip").
// Write "$$" to get a literal string that starts with "$".
//
//	{"all": [cond, ...]}            every sub-condition is true
//	{"any": [cond, ...]}            at least one is true
//	{"not": cond}                   negation
//	{"eq":  [a, b]}  {"ne": [a, b]} equality (numbers, strings, bools, lists)
//	{"lt"|"lte"|"gt"|"gte": [a, b]} numeric or string ordering
//	{"in":  [a, list]}              a is an element of list
//	{"contains": [list|str, b]}     list has element b / string has substring b
//	{"prefix": [str, p]}            str starts with p
//	{"cidr": [ip, cidr|[cidrs]]}    ip is inside one of the prefixes
//	{"exists": "$ref"}              the attribute is present (non-null)
//
// References:
//
//	subject.id, subject.email, subject.roles, subject.<attr>[.<nested>]
//	resource.type, resource.id, resource.<attr>[.<nested>]
//	env.ip, env.hour (0-23 UTC), env.weekday ("mon".."sun"), env.now (unix)
//
// Any comparison with a missing attribute is false (so {"not": ...} of it is
// true). Keep this in mind when writing deny policies.

// Condition is a compiled, validated condition tree.
type Condition interface {
	Eval(r *Request) bool
}

// ParseCondition compiles a JSON condition. Empty input or {} means "always".
func ParseCondition(data []byte) (Condition, error) {
	if len(strings.TrimSpace(string(data))) == 0 {
		return always{}, nil
	}
	var v any
	if err := json.Unmarshal(data, &v); err != nil {
		return nil, fmt.Errorf("condition: %w", err)
	}
	return compile(v, "$")
}

type always struct{}

func (always) Eval(*Request) bool { return true }

type (
	allCond []Condition
	anyCond []Condition
	notCond struct{ c Condition }
	binCond struct {
		op   string
		a, b operand
	}
	existsCond struct{ ref operand }
)

func (c allCond) Eval(r *Request) bool {
	for _, x := range c {
		if !x.Eval(r) {
			return false
		}
	}
	return true
}

func (c anyCond) Eval(r *Request) bool {
	return slices.ContainsFunc(c, func(x Condition) bool { return x.Eval(r) })
}

func (c notCond) Eval(r *Request) bool    { return !c.c.Eval(r) }
func (c existsCond) Eval(r *Request) bool { return c.ref.value(r) != nil }

func (c binCond) Eval(r *Request) bool {
	a, b := c.a.value(r), c.b.value(r)
	if a == nil || b == nil {
		return false
	}
	switch c.op {
	case "eq":
		return equal(a, b)
	case "ne":
		return !equal(a, b)
	case "lt", "lte", "gt", "gte":
		cmp, ok := compare(a, b)
		if !ok {
			return false
		}
		switch c.op {
		case "lt":
			return cmp < 0
		case "lte":
			return cmp <= 0
		case "gt":
			return cmp > 0
		default:
			return cmp >= 0
		}
	case "in":
		list, ok := b.([]any)
		return ok && slices.ContainsFunc(list, func(x any) bool { return equal(a, x) })
	case "contains":
		switch av := a.(type) {
		case []any:
			return slices.ContainsFunc(av, func(x any) bool { return equal(x, b) })
		case string:
			bs, ok := b.(string)
			return ok && strings.Contains(av, bs)
		}
		return false
	case "prefix":
		as, ok1 := a.(string)
		bs, ok2 := b.(string)
		return ok1 && ok2 && strings.HasPrefix(as, bs)
	case "cidr":
		return inCIDR(a, b)
	}
	return false
}

var binaryOps = []string{"eq", "ne", "lt", "lte", "gt", "gte", "in", "contains", "prefix", "cidr"}

func compile(v any, path string) (Condition, error) {
	m, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("condition %s: want an object, got %s", path, kind(v))
	}
	if len(m) == 0 {
		return always{}, nil
	}
	if len(m) != 1 {
		return nil, fmt.Errorf("condition %s: want exactly one operator, got %d keys", path, len(m))
	}
	for op, arg := range m {
		p := path + "." + op
		switch op {
		case "all", "any":
			items, ok := arg.([]any)
			if !ok || len(items) == 0 {
				return nil, fmt.Errorf("condition %s: want a non-empty array", p)
			}
			cs := make([]Condition, len(items))
			for i, it := range items {
				c, err := compile(it, fmt.Sprintf("%s[%d]", p, i))
				if err != nil {
					return nil, err
				}
				cs[i] = c
			}
			if op == "all" {
				return allCond(cs), nil
			}
			return anyCond(cs), nil
		case "not":
			c, err := compile(arg, p)
			if err != nil {
				return nil, err
			}
			return notCond{c}, nil
		case "exists":
			s, ok := arg.(string)
			if !ok {
				return nil, fmt.Errorf("condition %s: want a \"$ref\" string", p)
			}
			o, err := newOperand(s)
			if err != nil {
				return nil, fmt.Errorf("condition %s: %w", p, err)
			}
			if o.ref == nil {
				return nil, fmt.Errorf("condition %s: want a \"$ref\", got a literal", p)
			}
			return existsCond{o}, nil
		default:
			if !slices.Contains(binaryOps, op) {
				return nil, fmt.Errorf("condition %s: unknown operator %q", path, op)
			}
			pair, ok := arg.([]any)
			if !ok || len(pair) != 2 {
				return nil, fmt.Errorf("condition %s: want [a, b]", p)
			}
			a, err := newOperand(pair[0])
			if err != nil {
				return nil, fmt.Errorf("condition %s[0]: %w", p, err)
			}
			b, err := newOperand(pair[1])
			if err != nil {
				return nil, fmt.Errorf("condition %s[1]: %w", p, err)
			}
			if op == "cidr" && b.ref == nil {
				if err := validateCIDRs(b.lit); err != nil {
					return nil, fmt.Errorf("condition %s[1]: %w", p, err)
				}
			}
			return binCond{op: op, a: a, b: b}, nil
		}
	}
	panic("unreachable")
}

// operand is either a literal or an attribute reference.
type operand struct {
	lit any
	ref []string // e.g. ["subject", "team"]
}

func newOperand(v any) (operand, error) {
	s, ok := v.(string)
	if !ok || !strings.HasPrefix(s, "$") {
		return operand{lit: normalize(v)}, nil
	}
	if strings.HasPrefix(s, "$$") {
		return operand{lit: s[1:]}, nil
	}
	parts := strings.Split(s[1:], ".")
	if len(parts) < 2 || slices.Contains(parts, "") {
		return operand{}, fmt.Errorf("bad reference %q: want $subject.x, $resource.x or $env.x", s)
	}
	switch parts[0] {
	case "subject", "resource", "env":
	default:
		return operand{}, fmt.Errorf("bad reference %q: root must be subject, resource or env", s)
	}
	return operand{ref: parts}, nil
}

func (o operand) value(r *Request) any {
	if o.ref == nil {
		return o.lit
	}
	return r.lookup(o.ref)
}

// normalize converts Go values into the JSON-ish domain used for comparisons:
// string, float64, bool, []any, map[string]any, nil.
func normalize(v any) any {
	switch x := v.(type) {
	case nil, string, bool, float64:
		return x
	case int:
		return float64(x)
	case int64:
		return float64(x)
	case int32:
		return float64(x)
	case uint:
		return float64(x)
	case uint64:
		return float64(x)
	case float32:
		return float64(x)
	case []string:
		out := make([]any, len(x))
		for i, s := range x {
			out[i] = s
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = normalize(e)
		}
		return out
	case map[string]any:
		return x
	}
	return v
}

func equal(a, b any) bool {
	return reflect.DeepEqual(normalize(a), normalize(b))
}

func compare(a, b any) (int, bool) {
	switch av := normalize(a).(type) {
	case float64:
		bv, ok := normalize(b).(float64)
		if !ok {
			return 0, false
		}
		switch {
		case av < bv:
			return -1, true
		case av > bv:
			return 1, true
		}
		return 0, true
	case string:
		bv, ok := b.(string)
		if !ok {
			return 0, false
		}
		return strings.Compare(av, bv), true
	}
	return 0, false
}

func inCIDR(ip, cidrs any) bool {
	s, ok := ip.(string)
	if !ok {
		return false
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	var list []any
	switch c := cidrs.(type) {
	case string:
		list = []any{c}
	case []any:
		list = c
	default:
		return false
	}
	for _, x := range list {
		cs, ok := x.(string)
		if !ok {
			continue
		}
		if p, err := netip.ParsePrefix(cs); err == nil && p.Contains(addr) {
			return true
		}
	}
	return false
}

func validateCIDRs(v any) error {
	var list []any
	switch c := v.(type) {
	case string:
		list = []any{c}
	case []any:
		list = c
	default:
		return errors.New("want a CIDR string or array of CIDR strings")
	}
	for _, x := range list {
		s, ok := x.(string)
		if !ok {
			return errors.New("CIDR list must contain strings")
		}
		if _, err := netip.ParsePrefix(s); err != nil {
			return err
		}
	}
	return nil
}

func kind(v any) string {
	switch v.(type) {
	case nil:
		return "null"
	case string:
		return "string"
	case float64:
		return "number"
	case bool:
		return "boolean"
	case []any:
		return "array"
	}
	return fmt.Sprintf("%T", v)
}
