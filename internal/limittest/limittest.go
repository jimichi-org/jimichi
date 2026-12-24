// Package limittest brings a key close to its message limit, which no test
// could reach by sending.
package limittest

import (
	"reflect"
	"strings"
	"sync"
	"testing"
	"unsafe"
)

// Leave lets the key behind path, a dotted list of fields from holder to the
// struct that counts its messages, process left more of them. The count is the
// field used, taken at index where it is an array, and the limit stays. A
// counter with a lock mu is changed under it; for one without, the caller must
// see that nobody uses the key meanwhile
func Leave(t testing.TB, holder any, path string, index int, left uint64) {
	t.Helper()
	v := reflect.ValueOf(holder)
	for _, name := range strings.Split(path, ".") {
		v = field(t, v, name)
	}
	if mu := deref(v).FieldByName("mu"); mu.IsValid() {
		l := (*sync.Mutex)(unsafe.Pointer(mu.UnsafeAddr()))
		l.Lock()
		defer l.Unlock()
	}
	used, limit := field(t, v, "used"), field(t, v, "limit")
	if used.Kind() == reflect.Array {
		used = used.Index(index)
	}
	if limit.Uint() < left {
		t.Fatalf("%s: %d more messages against a limit of %d", path, left, limit.Uint())
	}
	*(*uint64)(unsafe.Pointer(used.UnsafeAddr())) = limit.Uint() - left
}

func deref(v reflect.Value) reflect.Value {
	for v.Kind() == reflect.Pointer {
		v = v.Elem()
	}
	return v
}

func field(t testing.TB, v reflect.Value, name string) reflect.Value {
	t.Helper()
	f := deref(v).FieldByName(name)
	if !f.IsValid() {
		t.Fatalf("no field %s in %s", name, deref(v).Type())
	}
	return f
}
