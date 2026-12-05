package wintunrun

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

func TestFrameRoundTripAndOperationShape(t *testing.T) {
	request := ipcFrame{kind: frameRequest, op: opStart, body: []byte("vless://raw-uri")}
	var wire bytes.Buffer
	if err := writeFrame(&wire, request); err != nil {
		t.Fatal(err)
	}
	got, err := readFrame(&wire)
	if err != nil {
		t.Fatal(err)
	}
	if got.kind != request.kind || got.op != request.op || got.status != request.status || !bytes.Equal(got.body, request.body) {
		t.Fatalf("round trip = %#v, want %#v", got, request)
	}

	for _, invalid := range []ipcFrame{
		{kind: frameRequest, op: opStart},
		{kind: frameRequest, op: opRepair, body: []byte("unexpected")},
		{kind: frameRequest, op: opRepair, status: statusInternal},
		{kind: frameResponse, op: opRepair, body: []byte("not a status")},
		{kind: frameLog, body: []byte{0}},
	} {
		if err := writeFrame(&bytes.Buffer{}, invalid); !errors.Is(err, errInvalidFrame) {
			t.Errorf("writeFrame(%#v) error = %v, want invalid-frame error", invalid, err)
		}
	}
}

func TestReadFrameRejectsOversizeBeforeBodyRead(t *testing.T) {
	var header [frameHeaderSize]byte
	copy(header[:4], "ZXTR")
	header[4], header[5], header[6] = protocolVersion, frameRequest, opStart
	binary.LittleEndian.PutUint32(header[12:], maxFrameBody+1)
	if _, err := readFrame(bytes.NewReader(header[:])); !errors.Is(err, errFrameTooLarge) {
		t.Fatalf("readFrame oversized header error = %v, want frame-too-large", err)
	}
}

func TestReadFrameRejectsNonzeroReservedHeader(t *testing.T) {
	var wire bytes.Buffer
	if err := writeFrame(&wire, ipcFrame{kind: frameRequest, op: opRepair}); err != nil {
		t.Fatal(err)
	}
	data := wire.Bytes()
	data[10] = 1
	if _, err := readFrame(bytes.NewReader(data)); !errors.Is(err, errInvalidFrame) {
		t.Fatalf("readFrame reserved byte error = %v, want invalid-frame", err)
	}
}
