package strictjson

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"sync"
	"unicode"
)

var unmarshalerType = reflect.TypeFor[json.Unmarshaler]()

func jsonType(t reflect.Type) reflect.Type {
	for t != nil && t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t != nil && reflect.PointerTo(t).Implements(unmarshalerType) {
		return nil
	}
	return t
}

type namedField struct {
	name      string
	typ       reflect.Type
	path      []int
	tagged    bool
	ambiguous bool
}

type fieldNames struct {
	exact  map[string]reflect.Type
	folded map[string]namedField
}

func (f fieldNames) resolve(name string) (string, reflect.Type) {
	if len(f.exact) != 0 {
		if t, ok := f.exact[name]; ok {
			return name, t
		}
		if field, ok := f.folded[foldName(name)]; ok {
			return field.name, field.typ
		}
	}
	return name, nil
}

var fieldNamesCache sync.Map // map[reflect.Type]fieldNames

func namesFor(t reflect.Type) fieldNames {
	if value, ok := fieldNamesCache.Load(t); ok {
		return value.(fieldNames)
	}
	fields, _ := fieldNamesCache.LoadOrStore(t, collectFieldNames(t))
	return fields.(fieldNames)
}

// Apply encoding/json's field promotion rules, resolving depth and explicit
// tags before choosing the first field in declaration order for a folded name.
func collectFieldNames(t reflect.Type) fieldNames {
	visited := make(map[reflect.Type]bool)
	candidates := make(map[string]namedField)
	level := []namedField{{typ: t}}
	for len(level) > 0 {
		var next []namedField
		nextIndex := make(map[reflect.Type]int)
		for _, outer := range level {
			if visited[outer.typ] {
				continue
			}
			visited[outer.typ] = true
			for i := range outer.typ.NumField() {
				sf := outer.typ.Field(i)
				fieldType := sf.Type
				if fieldType.Kind() == reflect.Pointer && fieldType.Name() == "" {
					fieldType = fieldType.Elem()
				}
				if !sf.IsExported() && !(sf.Anonymous && fieldType.Kind() == reflect.Struct) {
					continue
				}
				tag := sf.Tag.Get("json")
				if tag == "-" {
					continue
				}
				name, _, _ := strings.Cut(tag, ",")
				if !validTagName(name) {
					name = ""
				}
				path := append(slices.Clone(outer.path), i)
				if sf.Anonymous && name == "" && fieldType.Kind() == reflect.Struct {
					if index, ok := nextIndex[fieldType]; ok {
						next[index].ambiguous = true
					} else {
						nextIndex[fieldType] = len(next)
						next = append(next, namedField{typ: fieldType, path: path})
					}
					continue
				}
				tagged := name != ""
				if name == "" {
					name = sf.Name
				}
				field := namedField{name: name, typ: sf.Type, path: path, tagged: tagged, ambiguous: outer.ambiguous}
				old, exists := candidates[name]
				switch {
				case !exists || (len(path) == len(old.path) && tagged && !old.tagged):
					candidates[name] = field
				case len(path) == len(old.path) && tagged == old.tagged:
					old.ambiguous = true
					candidates[name] = old
				}
			}
		}
		level = next
	}

	fields := fieldNames{exact: make(map[string]reflect.Type), folded: make(map[string]namedField)}
	for name, field := range candidates {
		if field.ambiguous {
			continue
		}
		fields.exact[name] = field.typ
		key := foldName(name)
		if previous, ok := fields.folded[key]; !ok || slices.Compare(field.path, previous.path) < 0 {
			fields.folded[key] = field
		}
	}
	return fields
}

func validTagName(name string) bool {
	for _, r := range name {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) && !strings.ContainsRune("!#$%&()*+-./:;<=>?@[]^_{|}~ ", r) {
			return false
		}
	}
	return name != ""
}

func foldName(name string) string {
	return strings.Map(func(r rune) rune {
		for {
			next := unicode.SimpleFold(r)
			if next <= r {
				return next
			}
			r = next
		}
	}, name)
}
