package models

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
)

type GGUFInfo struct {
	Version         uint32 `json:"version"`
	TensorCount     uint64 `json:"tensor_count"`
	KVCount         uint64 `json:"kv_count"`
	Architecture    string `json:"architecture"`
	Name            string `json:"name,omitempty"`
	BlockCount      uint64 `json:"block_count"`
	ContextLength   uint64 `json:"context_length"`
	FileSizeBytes   int64  `json:"file_size_bytes"`
	EstimatedVRAMMB uint64 `json:"estimated_vram_mb"`
}

func ParseGGUFHeader(path string) (GGUFInfo, error) {
	var info GGUFInfo
	st, err := os.Stat(path)
	if err != nil {
		return info, err
	}
	info.FileSizeBytes = st.Size()
	if st.Size() < 24 {
		return info, errors.New("file too small for GGUF header")
	}
	f, err := os.Open(path)
	if err != nil {
		return info, err
	}
	defer f.Close()

	var magic [4]byte
	if _, err := io.ReadFull(f, magic[:]); err != nil {
		return info, err
	}
	if string(magic[:]) != "GGUF" {
		return info, errors.New("invalid GGUF magic")
	}
	if err := binary.Read(f, binary.LittleEndian, &info.Version); err != nil {
		return info, err
	}
	if info.Version < 2 || info.Version > 3 {
		return info, fmt.Errorf("unsupported GGUF version %d", info.Version)
	}
	if err := binary.Read(f, binary.LittleEndian, &info.TensorCount); err != nil {
		return info, err
	}
	if err := binary.Read(f, binary.LittleEndian, &info.KVCount); err != nil {
		return info, err
	}
	// Sanity bounds against malicious GGUF headers
	if info.TensorCount > 200000 || info.KVCount > 50000 {
		return info, errors.New("GGUF header counts exceed safety bounds")
	}

	// Best-effort read of first up to 64 KV pairs to extract architecture, block_count, context_length.
	limit := info.KVCount
	if limit > 64 {
		limit = 64
	}
	for i := uint64(0); i < limit; i++ {
		k, err := readGGUFString(f, 256)
		if err != nil {
			break
		}
		var vtype uint32
		if err := binary.Read(f, binary.LittleEndian, &vtype); err != nil {
			break
		}
		val, ok := readGGUFValue(f, vtype)
		if !ok {
			break
		}
		switch k {
		case "general.architecture":
			if s, ok := val.(string); ok {
				info.Architecture = s
			}
		case "general.name":
			if s, ok := val.(string); ok {
				info.Name = s
			}
		}
		if info.Architecture != "" {
			if k == info.Architecture+".block_count" {
				if u, ok := toUint64(val); ok {
					info.BlockCount = u
				}
			} else if k == info.Architecture+".context_length" {
				if u, ok := toUint64(val); ok {
					info.ContextLength = u
				}
			}
		}
	}

	// Estimate VRAM: file size in MB + 20% KV cache/runtime headroom (minimum 256 MB)
	sizeMB := uint64(st.Size() / (1024 * 1024))
	info.EstimatedVRAMMB = uint64(float64(sizeMB)*1.20) + 256
	return info, nil
}

func readGGUFString(r io.Reader, maxLen uint64) (string, error) {
	var n uint64
	if err := binary.Read(r, binary.LittleEndian, &n); err != nil {
		return "", err
	}
	if n > maxLen {
		return "", errors.New("string too long")
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return "", err
	}
	return string(buf), nil
}

func readGGUFValue(r io.Reader, vtype uint32) (any, bool) {
	switch vtype {
	case 0, 1, 7: // uint8, int8, bool
		var v byte
		if binary.Read(r, binary.LittleEndian, &v) != nil {
			return nil, false
		}
		return uint64(v), true
	case 2, 3: // uint16, int16
		var v uint16
		if binary.Read(r, binary.LittleEndian, &v) != nil {
			return nil, false
		}
		return uint64(v), true
	case 4, 5, 6: // uint32, int32, float32
		var v uint32
		if binary.Read(r, binary.LittleEndian, &v) != nil {
			return nil, false
		}
		return uint64(v), true
	case 8: // string
		s, err := readGGUFString(r, 4096)
		if err != nil {
			return nil, false
		}
		return s, true
	case 10, 11, 12: // uint64, int64, float64
		var v uint64
		if binary.Read(r, binary.LittleEndian, &v) != nil {
			return nil, false
		}
		return v, true
	default:
		// Skip arrays or unknown complex types safely by halting KV scan
		return nil, false
	}
}

func toUint64(v any) (uint64, bool) {
	u, ok := v.(uint64)
	return u, ok
}
