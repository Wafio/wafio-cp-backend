package agentserver

import (
	"google.golang.org/grpc/encoding"
	grpcproto "google.golang.org/grpc/encoding/proto"
	"google.golang.org/grpc/mem"
	"google.golang.org/protobuf/proto"
)

// The default codec takes its send buffers from a pool that has no size between these two, so a
// message of 40 KiB holds 1 MiB for as long as its stream does not read.
const (
	poolSizeBelowGap = 32 << 10
	poolSizeAboveGap = 1 << 20
)

// exactCodec is grpc's proto codec, but with a buffer of the message's size in that gap.
type exactCodec struct{ encoding.CodecV2 }

func newExactCodec() exactCodec { return exactCodec{encoding.GetCodecV2(grpcproto.Name)} }

func (c exactCodec) Marshal(v any) (mem.BufferSlice, error) {
	m, ok := v.(proto.Message)
	if !ok {
		return c.CodecV2.Marshal(v)
	}
	if size := proto.Size(m); size <= poolSizeBelowGap || size > poolSizeAboveGap {
		return c.CodecV2.Marshal(v)
	}
	b, err := proto.Marshal(m)
	if err != nil {
		return nil, err
	}
	return mem.BufferSlice{mem.SliceBuffer(b)}, nil
}
