package proto

import (
	"fmt"
	"testing"
)

func FuzzWireDecoders(f *testing.F) {
	for _, tc := range goldenKinds {
		f.Add(goldenFrame(f, tc.kind), tc.from == SideAgent)
	}
	f.Add([]byte("{}"), false)
	f.Add(fmt.Appendf(nil, `{"type":"register","payload":{"proto":%d,"device_id":"node","agent":{"version":"v1.2.3","os":"linux","arch":"amd64","variant":"standard","can_update":false},"new_field":true}}`, Version+1), true)
	f.Fuzz(func(t *testing.T, frame []byte, fromAgent bool) {
		from := SideHub
		if fromAgent {
			from = SideAgent
		}
		if env, payload, err := Decode(frame, from); err == nil {
			spec, ok := Spec(env.Type)
			if !ok || spec.From != from || len(frame) > spec.MaxSize ||
				(spec.PayloadMode == FieldRequired && payload == nil) || (spec.PayloadMode == FieldForbidden && payload != nil) {
				t.Fatalf("decoder accepted frame outside kind constraints: type=%v size=%d", env.Type, len(frame))
			}
		}
		if head, err := DecodeRegisterHead(frame); err == nil && !head.Valid() {
			t.Fatalf("decoder accepted invalid register head: %+v", head)
		}
	})
}
