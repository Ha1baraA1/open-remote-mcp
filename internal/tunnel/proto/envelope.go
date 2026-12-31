// Package proto defines the tunnel wire protocol shared by Hub and Agent.
package proto

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"unicode/utf8"

	"github.com/Ha1baraA1/open-remote-mcp/internal/strictjson"
)

// Version changes only when the tunnel protocol makes a breaking change.
const Version = 1

// RuntimeStatusSubprotocol opts both peers into reporting log fallbacks.
const RuntimeStatusSubprotocol = "ha1bara-remote-mcp.runtime-status"

type Kind string

const (
	KindRegister       Kind = "register"
	KindRegisterAck    Kind = "register_ack"
	KindPing           Kind = "ping"
	KindPong           Kind = "pong"
	KindToolCall       Kind = "tool.call"
	KindToolResult     Kind = "tool.result"
	KindToolCancel     Kind = "tool.cancel"
	KindJobStart       Kind = "job.start"
	KindJobProgress    Kind = "job.progress"
	KindJobResult      Kind = "job.result"
	KindJobCancel      Kind = "job.cancel"
	KindJobResultAck   Kind = "job.result_ack"
	KindConfigSet      Kind = "config.set"
	KindConfigAck      Kind = "config.ack"
	KindRuntimeSet     Kind = "runtime.set"
	KindRuntimeAck     Kind = "runtime.ack"
	KindLogFallback    Kind = "runtime.log_fallback"
	KindUpdateOffer    Kind = "update.offer"
	KindUpdatePrepared Kind = "update.prepared"
	KindUpdateReady    Kind = "update.ready"
	KindUpdateAborted  Kind = "update.aborted"
	KindUpdateDrain    Kind = "update.drain"
	KindUpdateCommit   Kind = "update.commit"
	KindUpdateReject   Kind = "update.reject"
)

type Side uint8

const (
	SideHub Side = iota + 1
	SideAgent
)

type Pattern uint8

const (
	PatternCall Pattern = iota + 1
	PatternReply
	PatternEvent
	PatternBarrier
)

type FieldMode uint8

const (
	FieldForbidden FieldMode = iota
	FieldRequired
	FieldOptional
)

type Lane uint8

const (
	LaneNone Lane = iota
	LaneHandshake
	LaneInline
	LaneGate
)

// Each WebSocket text frame carries one envelope. This shape is shared
// across protocol versions, including the version negotiation handshake.
type Envelope struct {
	Type    Kind            `json:"type"`
	ID      string          `json:"id,omitempty"`
	Payload json.RawMessage `json:"payload,omitempty"`
}

type KindSpec struct {
	Kind        Kind
	From        Side
	Pattern     Pattern
	IDMode      FieldMode
	PayloadMode FieldMode
	MaxSize     int
	Lane        Lane
	New         func() any
}

const (
	maxHeartbeatFrame = 1 << 10
	// Both reports carry the complete isolated path list. The Agent budgets
	// its escaped size before accepting a host configuration.
	maxPathReportFrame = 2 << 20
	// A runtime request can contain one host path with the same expansion.
	maxRuntimeSetFrame = 32 << 10
)

var kindSpecs = map[Kind]KindSpec{
	KindRegister:       {KindRegister, SideAgent, PatternCall, FieldForbidden, FieldRequired, maxPathReportFrame, LaneHandshake, newPayload[Register]},
	KindRegisterAck:    {KindRegisterAck, SideHub, PatternReply, FieldForbidden, FieldRequired, 64 << 10, LaneHandshake, newPayload[RegisterAck]},
	KindPing:           {KindPing, SideHub, PatternEvent, FieldForbidden, FieldForbidden, maxHeartbeatFrame, LaneInline, nil},
	KindPong:           {KindPong, SideAgent, PatternEvent, FieldForbidden, FieldOptional, maxHeartbeatFrame, LaneInline, newPayload[HeartbeatStats]},
	KindToolCall:       {KindToolCall, SideHub, PatternCall, FieldRequired, FieldRequired, MaxAgentMessage, LaneNone, newPayload[ToolCall]},
	KindToolResult:     {KindToolResult, SideAgent, PatternReply, FieldRequired, FieldRequired, MaxResultMessage, LaneInline, newPayload[ToolResult]},
	KindToolCancel:     {KindToolCancel, SideHub, PatternEvent, FieldRequired, FieldForbidden, 1 << 10, LaneNone, nil},
	KindJobStart:       {KindJobStart, SideHub, PatternCall, FieldRequired, FieldRequired, 4<<20 + 64<<10, LaneNone, newPayload[JobStart]},
	KindJobProgress:    {KindJobProgress, SideAgent, PatternEvent, FieldRequired, FieldRequired, 300 << 10, LaneInline, newPayload[JobProgress]},
	KindJobResult:      {KindJobResult, SideAgent, PatternEvent, FieldRequired, FieldRequired, MaxResultMessage, LaneGate, newPayload[ToolResult]},
	KindJobCancel:      {KindJobCancel, SideHub, PatternEvent, FieldRequired, FieldForbidden, 1 << 10, LaneNone, nil},
	KindJobResultAck:   {KindJobResultAck, SideHub, PatternEvent, FieldRequired, FieldForbidden, 1 << 10, LaneNone, nil},
	KindConfigSet:      {KindConfigSet, SideHub, PatternCall, FieldRequired, FieldRequired, 1 << 20, LaneNone, newPayload[ConfigPublish]},
	KindConfigAck:      {KindConfigAck, SideAgent, PatternReply, FieldRequired, FieldRequired, 1 << 20, LaneGate, newPayload[ConfigAck]},
	KindRuntimeSet:     {KindRuntimeSet, SideHub, PatternCall, FieldRequired, FieldRequired, maxRuntimeSetFrame, LaneNone, newPayload[RuntimeSet]},
	KindRuntimeAck:     {KindRuntimeAck, SideAgent, PatternReply, FieldRequired, FieldRequired, maxPathReportFrame, LaneGate, newPayload[RuntimeAck]},
	KindLogFallback:    {KindLogFallback, SideAgent, PatternEvent, FieldForbidden, FieldForbidden, 1 << 10, LaneGate, nil},
	KindUpdateOffer:    {KindUpdateOffer, SideHub, PatternBarrier, FieldForbidden, FieldRequired, 4 << 10, LaneNone, newPayload[UpdateOffer]},
	KindUpdatePrepared: {KindUpdatePrepared, SideAgent, PatternBarrier, FieldForbidden, FieldRequired, 1 << 10, LaneGate, newPayload[UpdateStep]},
	KindUpdateReady:    {KindUpdateReady, SideAgent, PatternBarrier, FieldForbidden, FieldRequired, 1 << 10, LaneGate, newPayload[UpdateStep]},
	KindUpdateAborted:  {KindUpdateAborted, SideAgent, PatternBarrier, FieldForbidden, FieldRequired, 4 << 10, LaneGate, newPayload[UpdateAborted]},
	KindUpdateDrain:    {KindUpdateDrain, SideHub, PatternBarrier, FieldForbidden, FieldRequired, 1 << 10, LaneNone, newPayload[UpdateStep]},
	KindUpdateCommit:   {KindUpdateCommit, SideHub, PatternBarrier, FieldForbidden, FieldRequired, 1 << 10, LaneNone, newPayload[UpdateStep]},
	KindUpdateReject:   {KindUpdateReject, SideHub, PatternBarrier, FieldForbidden, FieldRequired, 2 << 10, LaneNone, newPayload[UpdateReject]},
}

func newPayload[T any]() any { return new(T) }

// Spec returns the wire and routing constraints for kind.
func Spec(kind Kind) (KindSpec, bool) {
	spec, ok := kindSpecs[kind]
	return spec, ok
}

var (
	ErrInvalidEnvelope = errors.New("invalid tunnel envelope")
	ErrUnknownKind     = errors.New("unknown tunnel frame kind")
	ErrWrongDirection  = errors.New("unexpected tunnel frame direction")
	ErrFrameTooLarge   = errors.New("tunnel frame exceeds its size limit")
	ErrInvalidPayload  = errors.New("invalid tunnel payload")
)

// Decode returns the validated envelope and a pointer to its concrete payload.
// The payload is nil for kinds whose envelope carries no payload.
func Decode(frame []byte, from Side) (Envelope, any, error) {
	env, err := decodeEnvelope(frame)
	if err != nil {
		return Envelope{}, nil, err
	}
	payload, err := env.DecodePayload(from)
	if err != nil {
		return Envelope{}, nil, err
	}
	return env, payload, nil
}

func decodeEnvelope(frame []byte) (Envelope, error) {
	if len(frame) > MaxAgentMessage {
		return Envelope{}, ErrFrameTooLarge
	}
	if !utf8.Valid(frame) {
		return Envelope{}, ErrInvalidEnvelope
	}

	// Inspect only the frozen outer object. Its payload is decoded after
	// the envelope's size, shape, and direction checks.
	dec := json.NewDecoder(bytes.NewReader(frame))
	start, err := dec.Token()
	if err != nil || start != json.Delim('{') {
		return Envelope{}, ErrInvalidEnvelope
	}
	var env Envelope
	var idSeen bool // An explicit null or empty id is still forbidden on some frames.
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return Envelope{}, ErrInvalidEnvelope
		}
		switch key {
		case "type":
			if env.Type != "" || dec.Decode(&env.Type) != nil {
				return Envelope{}, ErrInvalidEnvelope
			}
			spec, ok := Spec(env.Type)
			if !ok {
				return Envelope{}, ErrUnknownKind
			}
			if len(frame) > spec.MaxSize {
				return Envelope{}, ErrFrameTooLarge
			}
		case "id":
			if idSeen || dec.Decode(&env.ID) != nil {
				return Envelope{}, ErrInvalidEnvelope
			}
			idSeen = true
		case "payload":
			if env.Payload != nil || dec.Decode(&env.Payload) != nil {
				return Envelope{}, ErrInvalidEnvelope
			}
		default:
			return Envelope{}, ErrInvalidEnvelope
		}
	}
	end, err := dec.Token()
	if err != nil || end != json.Delim('}') || env.Type == "" {
		return Envelope{}, ErrInvalidEnvelope
	}
	if _, err := dec.Token(); err != io.EOF {
		return Envelope{}, ErrInvalidEnvelope
	}
	spec := kindSpecs[env.Type]
	if idSeen != (spec.IDMode == FieldRequired) || !validID(spec, env.ID) {
		return Envelope{}, ErrInvalidEnvelope
	}
	if !validPayloadObject(spec, env.Payload) {
		return Envelope{}, ErrInvalidPayload
	}
	return env, nil
}

func validID(spec KindSpec, id string) bool {
	if spec.IDMode == FieldRequired {
		return ValidHeaderValue(id, 128)
	}
	return id == ""
}

func validPayloadObject(spec KindSpec, payload json.RawMessage) bool {
	if len(payload) == 0 {
		return spec.PayloadMode != FieldRequired
	}
	trimmed := bytes.TrimSpace(payload)
	return spec.PayloadMode != FieldForbidden && len(trimmed) > 2 && trimmed[0] == '{' && trimmed[len(trimmed)-1] == '}' &&
		len(bytes.TrimSpace(trimmed[1:len(trimmed)-1])) != 0
}

// DecodePayload validates the typed body of an envelope read from the channel.
func (env Envelope) DecodePayload(from Side) (any, error) {
	spec, ok := Spec(env.Type)
	if !ok {
		return nil, ErrUnknownKind
	}
	if spec.From != from {
		return nil, ErrWrongDirection
	}
	if !validID(spec, env.ID) {
		return nil, ErrInvalidEnvelope
	}
	if !validPayloadObject(spec, env.Payload) {
		return nil, ErrInvalidPayload
	}
	if len(env.Payload) == 0 {
		return nil, nil
	}
	payload := spec.New()
	// Older Agents must be able to read a newer Hub's negotiation result.
	opts := strictjson.Options{
		AllowUnknownFields: env.Type == KindRegisterAck, RequireExactFieldNames: env.Type == KindPong, FieldRules: wireFields,
	}
	if strictjson.DecodeBytes(env.Payload, payload, opts) != nil {
		return nil, ErrInvalidPayload
	}
	if err := validatePayload(env.Type, payload); err != nil {
		return nil, err
	}
	return payload, nil
}

// DecodeRegisterHead reads the fields needed to negotiate registration even
// when the sender's protocol defines a different register body.
func DecodeRegisterHead(frame []byte) (RegisterHead, error) {
	env, err := decodeEnvelope(frame)
	if err != nil {
		return RegisterHead{}, err
	}
	return env.DecodeRegisterHead()
}

func (env Envelope) DecodeRegisterHead() (RegisterHead, error) {
	if env.Type != KindRegister || env.ID != "" {
		return RegisterHead{}, ErrInvalidEnvelope
	}
	opts := strictjson.Options{AllowUnknownFields: true, MaxDepth: 10000, FieldRules: wireFields}
	var head RegisterHead
	if strictjson.DecodeBytes(env.Payload, &head, opts) != nil || !head.Valid() {
		return RegisterHead{}, ErrInvalidPayload
	}
	return head, nil
}

// Encode serializes one typed payload and checks the byte budget of the
// entire frame. Callers send the returned bytes without re-encoding them.
func Encode(kind Kind, id string, payload any) ([]byte, error) {
	spec, ok := Spec(kind)
	if !ok {
		return nil, ErrUnknownKind
	}
	if !validID(spec, id) {
		return nil, ErrInvalidEnvelope
	}
	pointer, err := typedPayload(spec, payload)
	if err != nil {
		return nil, err
	}
	if pointer != nil {
		if err := validatePayload(kind, pointer); err != nil {
			return nil, err
		}
	}
	frame, err := marshalFrame(kind, id, pointer)
	if err == nil && len(frame) > spec.MaxSize {
		return nil, ErrFrameTooLarge
	}
	return frame, err
}

func typedPayload(spec KindSpec, payload any) (any, error) {
	if spec.New == nil {
		if payload != nil {
			return nil, ErrInvalidPayload
		}
		return nil, nil
	}
	target := reflect.ValueOf(spec.New())
	value := reflect.ValueOf(payload)
	switch {
	case spec.PayloadMode == FieldOptional && (!value.IsValid() || value.Type() == target.Type() && value.IsNil()):
		return nil, nil
	case !value.IsValid():
		return nil, ErrInvalidPayload
	case value.Type() == target.Type().Elem():
		target.Elem().Set(value)
	case value.Type() == target.Type() && !value.IsNil():
		target.Elem().Set(value.Elem())
	default:
		return nil, ErrInvalidPayload
	}

	// Normalize callers' absent arguments before emitting the required JSON
	// object. The original request is left unchanged.
	switch request := target.Interface().(type) {
	case *ToolCall:
		if len(request.Args) == 0 {
			request.Args = json.RawMessage("{}")
		}
	case *JobStart:
		if len(request.Args) == 0 {
			request.Args = json.RawMessage("{}")
		}
	}
	return target.Interface(), nil
}

func marshalFrame(kind Kind, id string, payload any) ([]byte, error) {
	frame, err := json.Marshal(struct {
		Type    Kind   `json:"type"`
		ID      string `json:"id,omitempty"`
		Payload any    `json:"payload,omitempty"`
	}{kind, id, payload})
	if err != nil {
		return nil, ErrInvalidPayload
	}
	return frame, nil
}
