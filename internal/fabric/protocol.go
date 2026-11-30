package fabric

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
)

const (
	StreamControl   byte = 0x01
	StreamBench     byte = 0x02
	StreamRPCTunnel byte = 0x03
	StreamHTTPProxy byte = 0x04
	StreamWANInfer  byte = 0x05

	MaxControlFrameBytes = 1 * 1024 * 1024 // 1 MiB strict cap
	ControlReadTimeout   = 30 * time.Second
)

type ControlMsg struct {
	Type    string          `json:"type"` // "hello" | "heartbeat" | "rpc_alloc" | "rpc_alloc_resp" | "rpc_release" | "error"
	Payload json.RawMessage `json:"payload,omitempty"`
}

type HeartbeatPayload struct {
	PeerID        string   `json:"peer_id"`
	NodeName      string   `json:"node_name"`
	GuardState    string   `json:"guard_state"`
	VRAMCapRatio  float64  `json:"vram_cap_ratio"`
	LlamaBuildTag string   `json:"llama_build_tag"`
	OS            string   `json:"os"`
	Backend       string   `json:"backend"`
	VRAMTotalMB   uint64   `json:"vram_total_mb"`
	VRAMFreeMB    uint64   `json:"vram_free_mb"`
	TempC         float64  `json:"temp_c"`
	OnACPower     bool     `json:"on_ac_power"`
	ModelHashes   []string `json:"model_hashes,omitempty"`
	Addrs         []string `json:"addrs,omitempty"`
}

type RPCAllocRequest struct {
	TaskID   string `json:"task_id"`
	MaxMemMB uint64 `json:"max_mem_mb"`
}

type RPCAllocResponse struct {
	OK      bool   `json:"ok"`
	Port    int    `json:"port,omitempty"`
	Error   string `json:"error,omitempty"`
}

type RPCReleaseRequest struct {
	TaskID string `json:"task_id"`
}

func WriteFrame(w io.Writer, data []byte) error {
	if len(data) > MaxControlFrameBytes {
		return fmt.Errorf("frame too large: %d", len(data))
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(data)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(data)
	return err
}

func ReadFrame(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > MaxControlFrameBytes {
		return nil, errors.New("frame size out of bounds")
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(io.LimitReader(r, int64(n)), buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func WriteJSONFrame(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return WriteFrame(w, b)
}

func ReadJSONFrame(r io.Reader, v any) error {
	b, err := ReadFrame(r)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}
