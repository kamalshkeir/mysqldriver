package mysqldriver

import (
	"context"
	"encoding/binary"
	"math"
	"net"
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

func TestParseBinaryRowZeroDateNoOverflow(t *testing.T) {
	cols := []colMeta{
		{name: "created_at", fieldType: fieldTypeDateTime, oid: oidTimestamptz},
	}
	// 0x00 header | 1-byte NULL bitmap (not null) | datetime length = 0 (MySQL zero-date)
	pkt := []byte{0x00, 0x00, 0x00}
	var dst [1]rawCol
	var numBuf [1][8]byte
	parseBinaryRowInto(pkt, cols, dst[:], numBuf[:])
	if !dst[0].isNull {
		t.Fatalf("expected zero-date (len=0) to be treated as NULL/zero instead of overflowing int64, got %x", dst[0].data)
	}
}

func TestParseBinaryRowTimeFormat(t *testing.T) {
	cols := []colMeta{
		{name: "t1", fieldType: fieldTypeTime, oid: oidText},
		{name: "t2", fieldType: fieldTypeTime, oid: oidText},
	}
	// 0x00 header | 1-byte NULL bitmap (0x00)
	// t1: len=8, isNeg=0, days=0(4B LE), h=14, m=30, s=5
	// t2: len=12, isNeg=1, days=1(4B LE), h=1, m=2, s=3, us=456(4B LE) -> "-25:02:03.000456"
	var pkt []byte
	pkt = append(pkt, 0x00, 0x00)
	pkt = append(pkt, 8, 0, 0, 0, 0, 0, 14, 30, 5)
	pkt = append(pkt, 12, 1, 1, 0, 0, 0, 1, 2, 3)
	pkt = binary.LittleEndian.AppendUint32(pkt, 456)

	var dst [2]rawCol
	var numBuf [2][8]byte
	parseBinaryRowInto(pkt, cols, dst[:], numBuf[:])
	if dst[0].isNull || string(dst[0].data) != "14:30:05" {
		t.Fatalf("t1 got %q (isNull=%v), want %q", string(dst[0].data), dst[0].isNull, "14:30:05")
	}
	if dst[1].isNull || string(dst[1].data) != "-25:02:03.000456" {
		t.Fatalf("t2 got %q (isNull=%v), want %q", string(dst[1].data), dst[1].isNull, "-25:02:03.000456")
	}
}

func TestBinaryRowsEOFWithDeprecateEOFLongPacket(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	// Write a 12-byte OK-EOF packet (0xfe + 11 bytes payload) as MySQL 8 with CLIENT_DEPRECATE_EOF can send.
	go func() {
		payload := []byte{pktEOF, 0, 0, 2, 0, 0, 0, 'i', 'n', 'f', 'o', '!'}
		hdr := []byte{byte(len(payload)), 0, 0, 1}
		_, _ = server.Write(append(hdr, payload...))
	}()

	mc := &mysqlConn{
		conn:         client,
		rbuf:         make([]byte, 1024),
		deprecateEOF: true,
	}
	br := &BinaryRows{
		conn:    mc,
		cols:    []colMeta{{name: "id", fieldType: fieldTypeLongLong, oid: oidInt8}},
		curCols: make([]rawCol, 1),
		numBuf:  make([][8]byte, 1),
	}
	if br.Next() {
		t.Fatalf("BinaryRows.Next() returned true on 12-byte 0xfe EOF packet, want false")
	}
	if br.Err() != nil {
		t.Fatalf("unexpected err: %v", br.Err())
	}
}

func TestExecInsertBinaryOKPacket(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	// Respond to COM_STMT_EXECUTE with an OK packet: affected=1, lastInsertID=99
	go func() {
		buf := make([]byte, 256)
		_, _ = server.Read(buf)
		okPayload := []byte{pktOK, 1, 99, 0, 0, 0, 0}
		hdr := []byte{byte(len(okPayload)), 0, 0, 1}
		_, _ = server.Write(append(hdr, okPayload...))
	}()

	mc := &mysqlConn{
		conn: client,
		wbuf: make([]byte, 0, 256),
		rbuf: make([]byte, 1024),
		stmts: map[string]*preparedStmt{
			"INSERT INTO t (name) VALUES (?)": {id: 1, numParams: 1},
		},
	}
	pool := &DirectPool{
		idle: make(chan *mysqlConn, 1),
		sem:  make(chan struct{}, 1),
	}
	pool.sem <- struct{}{}
	pool.idle <- mc

	lastID, aff, err := pool.ExecInsertBinary(context.Background(), "INSERT INTO t (name) VALUES (?)", "alice")
	if err != nil || lastID != 99 || aff != 1 {
		t.Fatalf("ExecInsertBinary got id=%d aff=%d err=%v, want 99/1/nil", lastID, aff, err)
	}
}

func TestDirectPoolAcquireNoSemLeakOnRedialFail(t *testing.T) {
	p := &DirectPool{
		cfg:  dsnConfig{addr: "127.0.0.1:1"},
		idle: make(chan *mysqlConn, 1),
		sem:  make(chan struct{}, 1),
	}
	p.sem <- struct{}{}
	p.idle <- &mysqlConn{bad: true, closed: true}

	if _, err := p.acquire(context.Background()); err == nil {
		t.Fatalf("expected dial error on unreachable port")
	}
	if len(p.sem) != 0 {
		t.Fatalf("semaphore leaked after failed replacement dial: len(p.sem)=%d, want 0", len(p.sem))
	}
}
