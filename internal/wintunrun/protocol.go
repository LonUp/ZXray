package wintunrun

import (
	"encoding/binary"
	"errors"
	"io"
)

const (
	frameHeaderSize = 16
	maxFrameBody    = 1 << 20
	protocolVersion = 1
)

const (
	frameRequest  byte = 1
	frameResponse byte = 2
	frameLog      byte = 3
)

const (
	opStart  byte = 1
	opRepair byte = 2
	opStop   byte = 3
)

const (
	statusOK uint16 = iota
	statusInvalidRequest
	statusRecoveryFailed
	statusAssetsInvalid
	statusEngineFailed
	statusInternal
	statusMax = statusInternal
)

const (
	logPortBusy byte = iota + 1
	logEncryption
	logCertificate
	logRoutes
	logWintun
	logStartup
	logDNS
	logTimeout
	logRefused
	logWarning
	logStopFallback
	logMax = logStopFallback
)

var (
	errInvalidFrame  = errors.New("invalid wintun supervisor frame")
	errFrameTooLarge = errors.New("wintun supervisor frame exceeds limit")
)

type ipcFrame struct {
	kind   byte
	op     byte
	status uint16
	body   []byte
}

func validFrame(f ipcFrame) bool {
	if len(f.body) > maxFrameBody {
		return false
	}
	switch f.kind {
	case frameRequest:
		if f.status != statusOK {
			return false
		}
		switch f.op {
		case opStart:
			return len(f.body) != 0
		case opRepair, opStop:
			return len(f.body) == 0
		default:
			return false
		}
	case frameResponse:
		return f.op >= opStart && f.op <= opStop && len(f.body) == 0 && f.status <= statusMax
	case frameLog:
		return f.op == 0 && f.status == statusOK && len(f.body) == 1 && f.body[0] != 0 && f.body[0] <= logMax
	default:
		return false
	}
}

func writeFrame(w io.Writer, f ipcFrame) error {
	if !validFrame(f) {
		if len(f.body) > maxFrameBody {
			return errFrameTooLarge
		}
		return errInvalidFrame
	}
	var header [frameHeaderSize]byte
	copy(header[:4], "ZXTR")
	header[4] = protocolVersion
	header[5] = f.kind
	header[6] = f.op
	binary.LittleEndian.PutUint16(header[8:10], f.status)
	binary.LittleEndian.PutUint32(header[12:16], uint32(len(f.body)))
	if err := writeAll(w, header[:]); err != nil {
		return err
	}
	return writeAll(w, f.body)
}

func readFrame(r io.Reader) (ipcFrame, error) {
	var header [frameHeaderSize]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return ipcFrame{}, err
	}
	if string(header[:4]) != "ZXTR" || header[4] != protocolVersion || header[7] != 0 || header[10] != 0 || header[11] != 0 {
		return ipcFrame{}, errInvalidFrame
	}
	length := binary.LittleEndian.Uint32(header[12:16])
	if length > maxFrameBody {
		return ipcFrame{}, errFrameTooLarge
	}
	f := ipcFrame{
		kind:   header[5],
		op:     header[6],
		status: binary.LittleEndian.Uint16(header[8:10]),
	}
	if length != 0 {
		f.body = make([]byte, int(length))
		if _, err := io.ReadFull(r, f.body); err != nil {
			return ipcFrame{}, err
		}
	}
	if !validFrame(f) {
		return ipcFrame{}, errInvalidFrame
	}
	return f, nil
}

func writeAll(w io.Writer, data []byte) error {
	for len(data) != 0 {
		n, err := w.Write(data)
		if n > 0 {
			data = data[n:]
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}
