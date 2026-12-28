// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"path"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"text/template"
	"time"

	"github.com/codefreex/kestiro/pkg/safeyaml"
	"go.yaml.in/yaml/v3"
)

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// helmFunc is a template function. Templates pass whatever the values file
// holds, so every function takes any value and converts it.
type helmFunc func(a []any) (any, error)

func counted(r *helmRender, f any) any {
	fn, ok := f.(helmFunc)
	if !ok {
		return f
	}
	return func(a ...any) (any, error) {
		if r.calls++; r.calls > helmMaxCalls || r.ctx.Err() != nil {
			return nil, errHelmLimit
		}
		return fn(a)
	}
}

func hStr(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case []byte:
		return string(x)
	case error:
		return x.Error()
	case fmt.Stringer:
		return x.String()
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	}
	return fmt.Sprint(v)
}

func hInt(v any) int64 {
	switch x := v.(type) {
	case int:
		return int64(x)
	case int64:
		return x
	case float64:
		return int64(x)
	case bool:
		if x {
			return 1
		}
		return 0
	case string:
		n, _ := strconv.ParseInt(strings.TrimSpace(x), 0, 64)
		return n
	}
	if rv := reflect.ValueOf(v); rv.IsValid() && rv.CanInt() {
		return rv.Int()
	}
	return 0
}

func hFloat(v any) float64 {
	switch x := v.(type) {
	case float64:
		return x
	case string:
		f, _ := strconv.ParseFloat(x, 64)
		return f
	}
	return float64(hInt(v))
}

func hEmpty(v any) bool {
	truth, ok := template.IsTrue(v)
	return !ok || !truth
}

func hList(v any) []any {
	switch x := v.(type) {
	case nil:
		return nil
	case []any:
		return x
	}
	rv := reflect.ValueOf(v)
	if rv.Kind() != reflect.Slice && rv.Kind() != reflect.Array {
		return nil
	}
	out := make([]any, rv.Len())
	for i := range out {
		out[i] = rv.Index(i).Interface()
	}
	return out
}

func hMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func hYAML(v any) string {
	b, err := yaml.Marshal(v)
	if err != nil {
		return ""
	}
	// sigs.k8s.io/yaml indents lists less; both read the same.
	return strings.TrimSuffix(string(b), "\n")
}

func hIndent(n int64, s string) string {
	pad := strings.Repeat(" ", int(max(0, min(n, 200))))
	return pad + strings.ReplaceAll(s, "\n", "\n"+pad)
}

func hKeys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func hCopy(v any, depth int) any {
	if depth > 50 {
		return v
	}
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			out[k] = hCopy(e, depth+1)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = hCopy(e, depth+1)
		}
		return out
	}
	return v
}

var errHelmArgs = errors.New("a template function got too few values")

// helmFuncs are the functions of Helm templates. What Helm fetches from a
// cluster is empty, as it is for helm template, and made-up keys and
// passwords are fixed texts.
func helmFuncs(r *helmRender) map[string]any {
	out := map[string]any{}
	// def adds a function that needs at least n values.
	def := func(names string, n int, f func(a []any) any) {
		fn := helmFunc(func(a []any) (any, error) {
			if len(a) < n {
				return nil, errHelmArgs
			}
			return f(a), nil
		})
		for _, x := range strings.Fields(names) {
			out[x] = fn
		}
	}
	str := func(names string, f func(string) string) { def(names, 1, func(a []any) any { return f(hStr(a[0])) }) }
	str2 := func(names string, f func(arg, s string) any) {
		def(names, 2, func(a []any) any { return f(hStr(a[0]), hStr(a[1])) })
	}
	num := func(names string, f func(x, y int64) int64) {
		def(names, 1, func(a []any) any {
			t := hInt(a[0])
			for _, v := range a[1:] {
				t = f(t, hInt(v))
			}
			return t
		})
	}

	out["include"] = helmFunc(func(a []any) (any, error) {
		if len(a) < 2 {
			return nil, errHelmArgs
		}
		return r.include(hStr(a[0]), a[1])
	})
	out["tpl"] = helmFunc(func(a []any) (any, error) {
		if len(a) < 2 {
			return nil, errHelmArgs
		}
		return r.tpl(hStr(a[0]), a[1])
	})
	out["required"] = helmFunc(func(a []any) (any, error) {
		if len(a) < 2 {
			return nil, errHelmArgs
		}
		if a[1] == nil || a[1] == "" {
			return "required-value", nil
		}
		return a[1], nil
	})
	out["fail"] = helmFunc(func(a []any) (any, error) { return nil, errors.New("the chart refuses these values") })

	def("lookup", 0, func([]any) any { return map[string]any{} })
	def("default", 1, func(a []any) any {
		if len(a) < 2 || hEmpty(a[1]) {
			return a[0]
		}
		return a[1]
	})
	def("empty", 1, func(a []any) any { return hEmpty(a[0]) })
	def("coalesce", 0, func(a []any) any {
		for _, v := range a {
			if !hEmpty(v) {
				return v
			}
		}
		return nil
	})
	def("ternary", 3, func(a []any) any {
		if b, _ := a[2].(bool); b {
			return a[0]
		}
		return a[1]
	})
	def("all", 0, func(a []any) any {
		for _, v := range a {
			if hEmpty(v) {
				return false
			}
		}
		return true
	})
	def("any", 0, func(a []any) any {
		for _, v := range a {
			if !hEmpty(v) {
				return true
			}
		}
		return false
	})

	// Formats.
	def("toYaml toYamlPretty mustToYaml", 1, func(a []any) any { return hYAML(a[0]) })
	def("fromYaml", 1, func(a []any) any {
		m := map[string]any{}
		_ = safeyaml.Unmarshal([]byte(hStr(a[0])), &m)
		return m
	})
	def("fromYamlArray", 1, func(a []any) any {
		var l []any
		_ = safeyaml.Unmarshal([]byte(hStr(a[0])), &l)
		return l
	})
	def("toJson mustToJson toRawJson mustToRawJson toPrettyJson mustToPrettyJson", 1, func(a []any) any {
		b, _ := json.Marshal(a[0])
		return string(b)
	})
	def("fromJson mustFromJson", 1, func(a []any) any {
		var v any
		_ = json.Unmarshal([]byte(hStr(a[0])), &v)
		return v
	})
	def("fromJsonArray", 1, func(a []any) any {
		var l []any
		_ = json.Unmarshal([]byte(hStr(a[0])), &l)
		return l
	})
	def("toToml fromToml", 1, func(a []any) any { return "" })

	// Text.
	quote := func(q func(string) string) func(a []any) any {
		return func(a []any) any {
			var l []string
			for _, v := range a {
				if v != nil {
					l = append(l, q(hStr(v)))
				}
			}
			return strings.Join(l, " ")
		}
	}
	def("quote", 0, quote(strconv.Quote))
	def("squote", 0, quote(func(s string) string { return "'" + s + "'" }))
	def("indent", 2, func(a []any) any { return hIndent(hInt(a[0]), hStr(a[1])) })
	def("nindent", 2, func(a []any) any { return "\n" + hIndent(hInt(a[0]), hStr(a[1])) })
	str("trim", strings.TrimSpace)
	str("upper", strings.ToUpper)
	str("lower", strings.ToLower)
	str("title untitle", func(s string) string { return s })
	str("nospace", func(s string) string { return strings.Join(strings.Fields(s), "") })
	str("initials swapcase shuffle", func(s string) string { return s })
	str("camelcase", func(s string) string {
		var b strings.Builder
		for _, w := range strings.FieldsFunc(s, func(r rune) bool { return r == '_' || r == '-' || r == ' ' }) {
			b.WriteString(strings.ToUpper(w[:1]) + w[1:])
		}
		return b.String()
	})
	str("snakecase", func(s string) string { return strings.ToLower(strings.ReplaceAll(s, "-", "_")) })
	str("kebabcase", func(s string) string { return strings.ToLower(strings.ReplaceAll(s, "_", "-")) })
	str("b64enc", func(s string) string { return b64([]byte(s)) })
	str("b64dec", func(s string) string {
		b, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			return ""
		}
		return string(b)
	})
	str("b32enc b32dec", func(s string) string { return s })
	str("sha256sum", func(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) })
	str("sha1sum", func(s string) string { h := sha1.Sum([]byte(s)); return hex.EncodeToString(h[:]) })
	str("adler32sum", func(s string) string { return "0" })
	str("bcrypt", func(string) string { return "$2a$10$example" })
	str("base osBase", path.Base)
	str("dir osDir", path.Dir)
	str("ext osExt", path.Ext)
	str("clean osClean", path.Clean)
	str2("trimAll", func(c, s string) any { return strings.Trim(s, c) })
	str2("trimSuffix", func(x, s string) any { return strings.TrimSuffix(s, x) })
	str2("trimPrefix", func(x, s string) any { return strings.TrimPrefix(s, x) })
	str2("contains", func(x, s string) any { return strings.Contains(s, x) })
	str2("hasPrefix", func(x, s string) any { return strings.HasPrefix(s, x) })
	str2("hasSuffix", func(x, s string) any { return strings.HasSuffix(s, x) })
	str2("splitList", func(sep, s string) any {
		var l []any
		for _, p := range strings.Split(s, sep) {
			l = append(l, p)
		}
		return l
	})
	str2("split", func(sep, s string) any {
		m := map[string]any{}
		for i, p := range strings.Split(s, sep) {
			m["_"+strconv.Itoa(i)] = p
		}
		return m
	})
	def("splitn", 3, func(a []any) any {
		m := map[string]any{}
		for i, p := range strings.SplitN(hStr(a[2]), hStr(a[0]), int(hInt(a[1]))) {
			m["_"+strconv.Itoa(i)] = p
		}
		return m
	})
	def("trunc", 2, func(a []any) any {
		n, s := int(hInt(a[0])), hStr(a[1])
		if n < 0 && len(s)+n > 0 {
			return s[len(s)+n:]
		}
		if n >= 0 && len(s) > n {
			return s[:n]
		}
		return s
	})
	def("abbrev", 2, func(a []any) any {
		if n, s := int(hInt(a[0])), hStr(a[1]); n > 3 && len(s) > n {
			return s[:n-3] + "..."
		}
		return hStr(a[1])
	})
	def("substr", 3, func(a []any) any {
		from, to, s := int(hInt(a[0])), int(hInt(a[1])), hStr(a[2])
		if to < 0 || to > len(s) {
			to = len(s)
		}
		if from < 0 || from > to {
			from = 0
		}
		return s[from:to]
	})
	def("repeat", 2, func(a []any) any { return strings.Repeat(hStr(a[1]), int(max(0, min(hInt(a[0]), 10000)))) })
	def("replace", 3, func(a []any) any { return strings.ReplaceAll(hStr(a[2]), hStr(a[0]), hStr(a[1])) })
	def("cat", 0, func(a []any) any {
		var l []string
		for _, v := range a {
			l = append(l, hStr(v))
		}
		return strings.Join(l, " ")
	})
	def("plural", 3, func(a []any) any {
		if hInt(a[2]) == 1 {
			return a[0]
		}
		return a[1]
	})
	def("wrap", 2, func(a []any) any { return a[1] })
	def("wrapWith", 3, func(a []any) any { return a[2] })
	def("join", 2, func(a []any) any {
		var l []string
		for _, v := range hList(a[1]) {
			l = append(l, hStr(v))
		}
		if l == nil {
			return hStr(a[1])
		}
		return strings.Join(l, hStr(a[0]))
	})
	def("sortAlpha", 1, func(a []any) any {
		var l []string
		for _, v := range hList(a[0]) {
			l = append(l, hStr(v))
		}
		sort.Strings(l)
		return l
	})
	rx := func(names string, f func(re *regexp.Regexp, a []any) any) {
		def(names, 2, func(a []any) any {
			re, err := regexp.Compile(hStr(a[0]))
			if err != nil {
				return ""
			}
			return f(re, a)
		})
	}
	rx("regexMatch mustRegexMatch", func(re *regexp.Regexp, a []any) any { return re.MatchString(hStr(a[1])) })
	rx("regexFind mustRegexFind", func(re *regexp.Regexp, a []any) any { return re.FindString(hStr(a[1])) })
	rx("regexFindAll mustRegexFindAll", func(re *regexp.Regexp, a []any) any { return re.FindAllString(hStr(a[1]), 100) })
	rx("regexSplit mustRegexSplit", func(re *regexp.Regexp, a []any) any { return re.Split(hStr(a[1]), 100) })
	rx("regexReplaceAll mustRegexReplaceAll regexReplaceAllLiteral mustRegexReplaceAllLiteral", func(re *regexp.Regexp, a []any) any {
		if len(a) < 3 {
			return ""
		}
		return re.ReplaceAllString(hStr(a[1]), hStr(a[2]))
	})
	str("regexQuoteMeta", regexp.QuoteMeta)

	// Numbers.
	num("add", func(x, y int64) int64 { return x + y })
	num("sub", func(x, y int64) int64 { return x - y })
	num("mul", func(x, y int64) int64 { return x * y })
	num("max biggest", func(x, y int64) int64 { return max(x, y) })
	num("min", func(x, y int64) int64 { return min(x, y) })
	num("div", func(x, y int64) int64 {
		if y == 0 {
			return 0
		}
		return x / y
	})
	num("mod", func(x, y int64) int64 {
		if y == 0 {
			return 0
		}
		return x % y
	})
	def("add1", 1, func(a []any) any { return hInt(a[0]) + 1 })
	def("addf", 2, func(a []any) any { return hFloat(a[0]) + hFloat(a[1]) })
	def("subf", 2, func(a []any) any { return hFloat(a[0]) - hFloat(a[1]) })
	def("mulf", 2, func(a []any) any { return hFloat(a[0]) * hFloat(a[1]) })
	def("divf", 2, func(a []any) any { return hFloat(a[0]) / hFloat(a[1]) })
	def("floor", 1, func(a []any) any { return math.Floor(hFloat(a[0])) })
	def("ceil", 1, func(a []any) any { return math.Ceil(hFloat(a[0])) })
	def("round", 1, func(a []any) any { return math.Round(hFloat(a[0])) })
	def("int64", 1, func(a []any) any { return hInt(a[0]) })
	def("int", 1, func(a []any) any { return int(hInt(a[0])) })
	def("atoi", 1, func(a []any) any { return int(hInt(a[0])) })
	def("float64", 1, func(a []any) any { return hFloat(a[0]) })
	def("toDecimal", 1, func(a []any) any { n, _ := strconv.ParseInt(hStr(a[0]), 8, 64); return n })
	def("toString", 1, func(a []any) any { return hStr(a[0]) })
	def("toStrings", 1, func(a []any) any {
		var l []string
		for _, v := range hList(a[0]) {
			l = append(l, hStr(v))
		}
		return l
	})
	loop := func(from, to, step int64) []int {
		var l []int
		if step == 0 {
			return l
		}
		for i := from; (step > 0 && i < to || step < 0 && i > to) && len(l) < helmMaxLoop; i += step {
			l = append(l, int(i))
		}
		return l
	}
	def("until", 1, func(a []any) any { return loop(0, hInt(a[0]), 1) })
	def("untilStep", 3, func(a []any) any { return loop(hInt(a[0]), hInt(a[1]), hInt(a[2])) })
	def("seq", 1, func(a []any) any {
		from, to := int64(1), hInt(a[len(a)-1])
		if len(a) > 1 {
			from = hInt(a[0])
		}
		var l []string
		for _, n := range loop(from, to+1, 1) {
			l = append(l, strconv.Itoa(n))
		}
		return strings.Join(l, " ")
	})

	// Lists.
	def("list tuple", 0, func(a []any) any { return append([]any{}, a...) })
	def("first mustFirst", 1, func(a []any) any {
		if l := hList(a[0]); len(l) > 0 {
			return l[0]
		}
		return nil
	})
	def("last mustLast", 1, func(a []any) any {
		if l := hList(a[0]); len(l) > 0 {
			return l[len(l)-1]
		}
		return nil
	})
	def("rest mustRest", 1, func(a []any) any {
		if l := hList(a[0]); len(l) > 1 {
			return l[1:]
		}
		return []any{}
	})
	def("initial mustInitial", 1, func(a []any) any {
		if l := hList(a[0]); len(l) > 1 {
			return l[:len(l)-1]
		}
		return []any{}
	})
	def("append push mustAppend mustPush", 2, func(a []any) any { return append(append([]any{}, hList(a[0])...), a[1]) })
	def("prepend mustPrepend", 2, func(a []any) any { return append([]any{a[1]}, hList(a[0])...) })
	def("concat", 0, func(a []any) any {
		l := []any{}
		for _, v := range a {
			if l = append(l, hList(v)...); len(l) > 100000 {
				break
			}
		}
		return l
	})
	def("reverse mustReverse", 1, func(a []any) any {
		l := append([]any{}, hList(a[0])...)
		for i, j := 0, len(l)-1; i < j; i, j = i+1, j-1 {
			l[i], l[j] = l[j], l[i]
		}
		return l
	})
	has := func(l []any, v any) bool {
		for _, x := range l {
			if reflect.DeepEqual(x, v) {
				return true
			}
		}
		return false
	}
	def("has mustHas", 2, func(a []any) any { return has(hList(a[1]), a[0]) })
	def("without mustWithout", 1, func(a []any) any {
		l := []any{}
		for _, v := range hList(a[0]) {
			if !has(a[1:], v) {
				l = append(l, v)
			}
		}
		return l
	})
	def("uniq mustUniq", 1, func(a []any) any {
		l := []any{}
		for _, v := range hList(a[0]) {
			if !has(l, v) {
				l = append(l, v)
			}
		}
		return l
	})
	def("compact mustCompact", 1, func(a []any) any {
		l := []any{}
		for _, v := range hList(a[0]) {
			if !hEmpty(v) {
				l = append(l, v)
			}
		}
		return l
	})
	def("chunk mustChunk", 2, func(a []any) any { return []any{a[1]} })
	def("slice mustSlice", 1, func(a []any) any { return a[0] })

	// Maps.
	def("dict", 0, func(a []any) any {
		m := map[string]any{}
		for i := 0; i < len(a); i += 2 {
			if i+1 < len(a) {
				m[hStr(a[i])] = a[i+1]
			} else {
				m[hStr(a[i])] = ""
			}
		}
		return m
	})
	def("get", 2, func(a []any) any {
		if v, ok := hMap(a[0])[hStr(a[1])]; ok {
			return v
		}
		return ""
	})
	def("set", 3, func(a []any) any {
		if m := hMap(a[0]); m != nil {
			m[hStr(a[1])] = a[2]
		}
		return a[0]
	})
	def("unset", 2, func(a []any) any { delete(hMap(a[0]), hStr(a[1])); return a[0] })
	def("hasKey", 2, func(a []any) any { _, ok := hMap(a[0])[hStr(a[1])]; return ok })
	def("pluck", 1, func(a []any) any {
		l := []any{}
		for _, m := range a[1:] {
			if v, ok := hMap(m)[hStr(a[0])]; ok {
				l = append(l, v)
			}
		}
		return l
	})
	def("keys", 0, func(a []any) any {
		var l []string
		for _, m := range a {
			l = append(l, hKeys(hMap(m))...)
		}
		return l
	})
	def("values", 1, func(a []any) any {
		l, m := []any{}, hMap(a[0])
		for _, k := range hKeys(m) {
			l = append(l, m[k])
		}
		return l
	})
	pick := func(keep bool) func(a []any) any {
		return func(a []any) any {
			m := map[string]any{}
			want := map[string]bool{}
			for _, k := range a[1:] {
				for _, x := range append(hList(k), k) {
					want[hStr(x)] = true
				}
			}
			for k, v := range hMap(a[0]) {
				if want[k] == keep {
					m[k] = v
				}
			}
			return m
		}
	}
	def("pick", 1, pick(true))
	def("omit", 1, pick(false))
	merge := func(overwrite bool) func(a []any) any {
		return func(a []any) any {
			dst := hMap(a[0])
			if dst == nil {
				return map[string]any{}
			}
			for _, x := range a[1:] {
				var m map[string]any
				if overwrite {
					m = mergeValues(hMap(x), dst)
				} else {
					m = mergeValues(dst, hMap(x))
				}
				for k, v := range m {
					dst[k] = v
				}
			}
			return dst
		}
	}
	def("merge mustMerge", 1, merge(false))
	def("mergeOverwrite mustMergeOverwrite", 1, merge(true))
	def("deepCopy mustDeepCopy", 1, func(a []any) any { return hCopy(a[0], 0) })
	def("dig", 3, func(a []any) any {
		var v any = a[len(a)-1]
		for _, k := range a[:len(a)-2] {
			m := hMap(v)
			x, ok := m[hStr(k)]
			if !ok {
				return a[len(a)-2]
			}
			v = x
		}
		return v
	})

	// Kinds of values.
	kind := func(v any) string {
		if v == nil {
			return "invalid"
		}
		return reflect.TypeOf(v).Kind().String()
	}
	def("kindOf", 1, func(a []any) any { return kind(a[0]) })
	def("typeOf", 1, func(a []any) any { return fmt.Sprintf("%T", a[0]) })
	def("kindIs", 2, func(a []any) any { return kind(a[1]) == hStr(a[0]) })
	def("typeIs typeIsLike", 2, func(a []any) any { return strings.TrimPrefix(fmt.Sprintf("%T", a[1]), "*") == hStr(a[0]) })
	def("deepEqual", 2, func(a []any) any { return reflect.DeepEqual(a[0], a[1]) })

	// Versions, dates and made-up keys.
	def("semverCompare", 2, func(a []any) any { return versionFits(hStr(a[0]), hStr(a[1])) })
	def("semver", 1, func(a []any) any {
		v := versionParts(hStr(a[0]))
		return map[string]any{"Major": v[0], "Minor": v[1], "Patch": v[2], "Original": hStr(a[0])}
	})
	def("now", 0, func([]any) any { return time.Unix(0, 0).UTC() })
	def("date dateInZone date_in_zone htmlDate htmlDateInZone dateModify date_modify mustDateModify toDate mustToDate ago duration durationRound unixEpoch", 0, func([]any) any { return "2026-01-01" })
	def("randAlphaNum randAlpha randNumeric randAscii randBytes derivePassword htpasswd genPrivateKey uuidv4 encryptAES decryptAES", 0, func([]any) any { return "${generated}" })
	def("randInt", 0, func([]any) any { return 1 })
	def("genCA genSelfSignedCert genSignedCert genCAWithKey genSelfSignedCertWithKey genSignedCertWithKey buildCustomCert", 0, func([]any) any {
		return map[string]any{"Cert": "${generated}", "Key": "${generated}"}
	})
	def("urlParse", 1, func(a []any) any { return map[string]any{"host": "", "scheme": "", "path": hStr(a[0])} })
	def("urlJoin getHostByName", 0, func([]any) any { return "" })
	return out
}

var versionNumRe = regexp.MustCompile(`\d+`)

func versionParts(s string) [3]int64 {
	var v [3]int64
	core, _, _ := strings.Cut(strings.TrimLeft(strings.TrimSpace(s), "vV"), "-")
	core, _, _ = strings.Cut(core, "+")
	for i, p := range strings.SplitN(core, ".", 3) {
		v[i], _ = strconv.ParseInt(versionNumRe.FindString(p), 10, 64)
	}
	return v
}

func versionLess(a, b [3]int64) bool {
	for i := range a {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return false
}

var constraintRe = regexp.MustCompile(`(>=|<=|!=|=|>|<|\^|~)?\s*(v?[\dxX*][\w.\-+*]*)`)

// versionFits checks a constraint such as ">=1.19-0 <1.30" or "^1.2 || ~2.1".
func versionFits(constraint, version string) bool {
	v := versionParts(version)
	for _, alt := range strings.Split(constraint, "||") {
		ok, any := true, false
		for _, m := range constraintRe.FindAllStringSubmatch(alt, -1) {
			any = true
			c := versionParts(m[2])
			next := c
			switch m[1] {
			case ">=":
				ok = ok && !versionLess(v, c)
			case ">":
				ok = ok && versionLess(c, v)
			case "<":
				ok = ok && versionLess(v, c)
			case "<=":
				ok = ok && !versionLess(c, v)
			case "!=":
				ok = ok && v != c
			case "^":
				if c[0] > 0 {
					next = [3]int64{c[0] + 1}
				} else {
					next = [3]int64{0, c[1] + 1}
				}
				ok = ok && !versionLess(v, c) && versionLess(v, next)
			case "~":
				next = [3]int64{c[0], c[1] + 1}
				if !strings.Contains(m[2], ".") {
					next = [3]int64{c[0] + 1}
				}
				ok = ok && !versionLess(v, c) && versionLess(v, next)
			default:
				switch strings.Count(m[2], ".") {
				case 0:
					ok = ok && (v[0] == c[0] || strings.ContainsAny(m[2], "xX*"))
				case 1:
					ok = ok && v[0] == c[0] && (v[1] == c[1] || strings.ContainsAny(m[2], "xX*"))
				default:
					ok = ok && (v == c || strings.ContainsAny(m[2], "xX*") && v[0] == c[0])
				}
			}
		}
		if ok && any {
			return true
		}
	}
	return false
}
