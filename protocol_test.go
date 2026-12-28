package mysqldriver

import (
	"encoding/binary"
	"math"
	"testing"
)

func TestParseMySQLDSN(t *testing.T) {
	cfg, err := parseMySQLDSN("bench:benchpass@tcp(127.0.0.1:3307)/benchdb?parseTime=true")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.user != "bench" || cfg.password != "benchpass" || cfg.addr != "127.0.0.1:3307" || cfg.database != "benchdb" {
		t.Fatalf("unexpected cfg: %+v", cfg)
	}
}

func TestParseBinaryRowZeroAlloc(t *testing.T) {
	cols := []colMeta{
		{name: "id", fieldType: fieldTypeLongLong, oid: oidInt8},
		{name: "name", fieldType: fieldTypeVarString, oid: oidText},
		{name: "score", fieldType: fieldTypeDouble, oid: oidFloat8},
		{name: "empty", fieldType: fieldTypeVarString, oid: oidText},
	}
	// Binary row packet:
	// 0x00 header | 1-byte NULL bitmap (col 3 is NULL -> bit (3+2)=5 -> 0x20)
	// | int64(42) LE | lenenc("Kamal") | float64(9.5) LE
	var pkt []byte
	pkt = append(pkt, 0x00, 1<<5)
	pkt = binary.LittleEndian.AppendUint64(pkt, 42)
	pkt = append(pkt, 5)
	pkt = append(pkt, "Kamal"...)
	pkt = binary.LittleEndian.AppendUint64(pkt, math.Float64bits(9.5))

	var dst [4]rawCol
	var numBuf [4][8]byte
	allocs := testing.AllocsPerRun(100, func() {
		parseBinaryRowInto(pkt, cols, dst[:], numBuf[:])
	})
	if allocs != 0 {
		t.Fatalf("expected 0 allocs/op, got %v", allocs)
	}
	if dst[0].isNull || binary.BigEndian.Uint64(dst[0].data) != 42 {
		t.Fatalf("unexpected col 0: %+v", dst[0])
	}
	if dst[1].isNull || string(dst[1].data) != "Kamal" {
		t.Fatalf("unexpected col 1: %q", string(dst[1].data))
	}
	if dst[2].isNull || math.Float64frombits(binary.BigEndian.Uint64(dst[2].data)) != 9.5 {
		t.Fatalf("unexpected col 2: %+v", dst[2])
	}
	if !dst[3].isNull {
		t.Fatalf("expected col 3 NULL")
	}
}
