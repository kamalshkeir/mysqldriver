package mysqldriver

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"strings"
	"time"
)

// Shared OIDs matching Korm's BinaryRows wire contract (zero cross-imports).
const (
	oidBool        uint32 = 16
	oidBytea       uint32 = 17
	oidInt8        uint32 = 20
	oidText        uint32 = 25
	oidFloat8      uint32 = 701
	oidTimestamptz uint32 = 1184
	pgEpochUnixSec int64  = 946684800
)

// MySQL protocol constants.
const (
	comQuit        byte = 0x01
	comQuery       byte = 0x03
	comStmtPrepare byte = 0x16
	comStmtExecute byte = 0x17
	comStmtClose   byte = 0x19

	pktOK  byte = 0x00
	pktEOF byte = 0xfe
	pktERR byte = 0xff

	capLongPassword     uint32 = 1 << 0
	capLongFlag         uint32 = 1 << 2
	capConnectWithDB    uint32 = 1 << 3
	capProtocol41       uint32 = 1 << 9
	capTransactions     uint32 = 1 << 13
	capSecureConnection uint32 = 1 << 15
	capPluginAuth       uint32 = 1 << 19
	capDeprecateEOF     uint32 = 1 << 24

	// MySQL field types.
	fieldTypeDecimal    byte = 0x00
	fieldTypeTiny       byte = 0x01
	fieldTypeShort      byte = 0x02
	fieldTypeLong       byte = 0x03
	fieldTypeFloat      byte = 0x04
	fieldTypeDouble     byte = 0x05
	fieldTypeNull       byte = 0x06
	fieldTypeTimestamp  byte = 0x07
	fieldTypeLongLong   byte = 0x08
	fieldTypeInt24      byte = 0x09
	fieldTypeDate       byte = 0x0a
	fieldTypeTime       byte = 0x0b
	fieldTypeDateTime   byte = 0x0c
	fieldTypeYear       byte = 0x0d
	fieldTypeVarchar    byte = 0x0f
	fieldTypeBit        byte = 0x10
	fieldTypeJSON       byte = 0xf5
	fieldTypeNewDecimal byte = 0xf6
	fieldTypeTinyBlob   byte = 0xf9
	fieldTypeMediumBlob byte = 0xfa
	fieldTypeLongBlob   byte = 0xfb
	fieldTypeBlob       byte = 0xfc
	fieldTypeVarString  byte = 0xfd
	fieldTypeString     byte = 0xfe

	flagUnsigned uint16 = 0x0020
	flagBinary   uint16 = 0x0080

	maxPreparedPerConn = 256
)

type dsnConfig struct {
	user     string
	password string
	addr     string
	database string
}

// parseMySQLDSN parses go-sql-driver/mysql DSN format:
// user:password@tcp(host:port)/dbname?params
func parseMySQLDSN(dsn string) (dsnConfig, error) {
	cfg := dsnConfig{addr: "127.0.0.1:3306"}
	if q := strings.IndexByte(dsn, '?'); q >= 0 {
		dsn = dsn[:q]
	}
	slash := strings.LastIndexByte(dsn, '/')
	if slash >= 0 {
		cfg.database = dsn[slash+1:]
		dsn = dsn[:slash]
	}
	at := strings.LastIndexByte(dsn, '@')
	if at >= 0 {
		userPass := dsn[:at]
		hostPart := dsn[at+1:]
		if colon := strings.IndexByte(userPass, ':'); colon >= 0 {
			cfg.user = userPass[:colon]
			cfg.password = userPass[colon+1:]
		} else {
			cfg.user = userPass
		}
		if strings.HasPrefix(hostPart, "tcp(") && strings.HasSuffix(hostPart, ")") {
			cfg.addr = hostPart[4 : len(hostPart)-1]
		} else if hostPart != "" {
			cfg.addr = hostPart
		}
	}
	if cfg.user == "" {
		cfg.user = "root"
	}
	return cfg, nil
}

type colMeta struct {
	name      string
	fieldType byte
	flags     uint16
	oid       uint32
}

type preparedStmt struct {
	id        uint32
	numParams uint16
	cols      []colMeta
}

type rawCol struct {
	data   []byte
	isNull bool
}

type mysqlConn struct {
	conn         net.Conn
	cfg          dsnConfig
	wbuf         []byte
	rbuf         []byte
	rpos         int
	rlen         int
	seq          byte
	deprecateEOF bool
	stmts        map[string]*preparedStmt
	closed       bool
	bad          bool
}

func dialMySQLConn(ctx context.Context, cfg dsnConfig) (*mysqlConn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var d net.Dialer
	raw, err := d.DialContext(ctx, "tcp", cfg.addr)
	if err != nil {
		return nil, err
	}
	if tc, ok := raw.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	mc := &mysqlConn{
		conn:  raw,
		cfg:   cfg,
		wbuf:  make([]byte, 0, 4096),
		rbuf:  make([]byte, 16384),
		stmts: make(map[string]*preparedStmt, 32),
	}
	if err := mc.handshake(ctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	return mc, nil
}

func (c *mysqlConn) setDeadline(ctx context.Context) {
	if ctx != nil {
		if dl, ok := ctx.Deadline(); ok {
			_ = c.conn.SetDeadline(dl)
			return
		}
	}
	_ = c.conn.SetDeadline(time.Time{})
}

func (c *mysqlConn) closeConn() {
	if c.closed {
		return
	}
	c.closed = true
	c.wbuf = c.wbuf[:0]
	c.wbuf = append(c.wbuf, 1, 0, 0, 0, comQuit)
	_, _ = c.conn.Write(c.wbuf)
	_ = c.conn.Close()
}

func (c *mysqlConn) ensure(n int) error {
	if c.rlen-c.rpos >= n {
		return nil
	}
	if c.rpos > 0 {
		copy(c.rbuf, c.rbuf[c.rpos:c.rlen])
		c.rlen -= c.rpos
		c.rpos = 0
	}
	if n > len(c.rbuf) {
		nb := make([]byte, max(n, len(c.rbuf)*2))
		copy(nb, c.rbuf[:c.rlen])
		c.rbuf = nb
	}
	for c.rlen < n {
		nr, err := c.conn.Read(c.rbuf[c.rlen:])
		if err != nil {
			c.bad = true
			return err
		}
		c.rlen += nr
	}
	return nil
}

// readPacket reads one MySQL packet and returns a zero-copy sub-slice of c.rbuf.
func (c *mysqlConn) readPacket() ([]byte, error) {
	if err := c.ensure(4); err != nil {
		return nil, err
	}
	pktLen := int(c.rbuf[c.rpos]) | int(c.rbuf[c.rpos+1])<<8 | int(c.rbuf[c.rpos+2])<<16
	c.seq = c.rbuf[c.rpos+3] + 1
	total := 4 + pktLen
	if err := c.ensure(total); err != nil {
		return nil, err
	}
	payload := c.rbuf[c.rpos+4 : c.rpos+total]
	c.rpos += total
	return payload, nil
}

func (c *mysqlConn) writePacket(payload []byte) error {
	n := len(payload)
	var hdr [4]byte
	hdr[0] = byte(n)
	hdr[1] = byte(n >> 8)
	hdr[2] = byte(n >> 16)
	hdr[3] = c.seq
	c.seq++
	c.wbuf = c.wbuf[:0]
	c.wbuf = append(c.wbuf, hdr[:]...)
	c.wbuf = append(c.wbuf, payload...)
	if _, err := c.conn.Write(c.wbuf); err != nil {
		c.bad = true
		return err
	}
	return nil
}

func (c *mysqlConn) handshake(ctx context.Context) error {
	c.setDeadline(ctx)
	defer c.setDeadline(nil)

	pkt, err := c.readPacket()
	if err != nil {
		return err
	}
	if len(pkt) == 0 || pkt[0] == pktERR {
		return parseErrPacket(pkt)
	}
	if pkt[0] != 10 {
		return fmt.Errorf("mysqldriver: unsupported protocol version %d", pkt[0])
	}

	pos := 1
	nul := bytes.IndexByte(pkt[pos:], 0)
	if nul < 0 {
		return errors.New("mysqldriver: malformed handshake")
	}
	pos += nul + 1
	if pos+4+8+1+2+1+2+2+1+10 > len(pkt) {
		return errors.New("mysqldriver: truncated handshake")
	}
	pos += 4 // connection ID
	authPart1 := pkt[pos : pos+8]
	pos += 8 + 1 // filler
	capLow := uint32(binary.LittleEndian.Uint16(pkt[pos : pos+2]))
	pos += 2 + 1 + 2 // charset + status flags
	capHigh := uint32(binary.LittleEndian.Uint16(pkt[pos : pos+2]))
	serverCaps := capLow | (capHigh << 16)
	pos += 2
	authLen := int(pkt[pos])
	pos += 1 + 10 // reserved

	var scramble []byte
	scramble = append(scramble, authPart1...)
	if serverCaps&capSecureConnection != 0 && pos < len(pkt) {
		part2Len := max(13, authLen-8)
		if pos+part2Len > len(pkt) {
			part2Len = len(pkt) - pos
		}
		part2 := pkt[pos : pos+part2Len]
		if len(part2) > 0 && part2[len(part2)-1] == 0 {
			part2 = part2[:len(part2)-1]
		}
		scramble = append(scramble, part2...)
		pos += part2Len
	}
	authPlugin := "mysql_native_password"
	if serverCaps&capPluginAuth != 0 && pos < len(pkt) {
		if z := bytes.IndexByte(pkt[pos:], 0); z >= 0 {
			authPlugin = string(pkt[pos : pos+z])
		} else {
			authPlugin = string(pkt[pos:])
		}
	}

	clientCaps := capLongPassword | capLongFlag | capProtocol41 | capTransactions | capSecureConnection | capPluginAuth
	if c.cfg.database != "" {
		clientCaps |= capConnectWithDB
	}
	if serverCaps&capDeprecateEOF != 0 {
		clientCaps |= capDeprecateEOF
		c.deprecateEOF = true
	}

	authResp := computeAuthResponse(authPlugin, c.cfg.password, scramble)

	var resp []byte
	resp = binary.LittleEndian.AppendUint32(resp, clientCaps)
	resp = binary.LittleEndian.AppendUint32(resp, 1<<24) // max packet size
	resp = append(resp, 45)                              // utf8mb4_general_ci
	resp = append(resp, make([]byte, 23)...)
	resp = append(resp, c.cfg.user...)
	resp = append(resp, 0)
	resp = append(resp, byte(len(authResp)))
	resp = append(resp, authResp...)
	if c.cfg.database != "" {
		resp = append(resp, c.cfg.database...)
		resp = append(resp, 0)
	}
	resp = append(resp, authPlugin...)
	resp = append(resp, 0)

	if err := c.writePacket(resp); err != nil {
		return err
	}

	for {
		rpkt, err := c.readPacket()
		if err != nil {
			return err
		}
		if len(rpkt) == 0 {
			return io.ErrUnexpectedEOF
		}
		switch rpkt[0] {
		case pktOK:
			return nil
		case pktERR:
			return parseErrPacket(rpkt)
		case 0xfe: // AuthSwitchRequest
			z := bytes.IndexByte(rpkt[1:], 0)
			if z < 0 {
				return errors.New("mysqldriver: malformed auth switch")
			}
			authPlugin = string(rpkt[1 : 1+z])
			newScramble := rpkt[1+z+1:]
			if len(newScramble) > 0 && newScramble[len(newScramble)-1] == 0 {
				newScramble = newScramble[:len(newScramble)-1]
			}
			scramble = append([]byte(nil), newScramble...)
			sw := computeAuthResponse(authPlugin, c.cfg.password, scramble)
			if err := c.writePacket(sw); err != nil {
				return err
			}
		case 0x01: // AuthMoreData (caching_sha2_password)
			if len(rpkt) >= 2 && rpkt[1] == 0x03 {
				// Fast auth succeeded; read final OK packet.
				continue
			}
			if len(rpkt) >= 2 && rpkt[1] == 0x04 {
				// Request RSA public key from server.
				if err := c.writePacket([]byte{0x02}); err != nil {
					return err
				}
				keyPkt, err := c.readPacket()
				if err != nil {
					return err
				}
				if len(keyPkt) < 2 || keyPkt[0] != 0x01 {
					return parseErrPacket(keyPkt)
				}
				enc, err := encryptCachingSHA2Password(c.cfg.password, scramble, keyPkt[1:])
				if err != nil {
					return err
				}
				if err := c.writePacket(enc); err != nil {
					return err
				}
			}
		}
	}
}

func computeAuthResponse(plugin, password string, scramble []byte) []byte {
	if password == "" {
		return nil
	}
	if plugin == "caching_sha2_password" {
		s1 := sha256.Sum256([]byte(password))
		s2 := sha256.Sum256(s1[:])
		h := sha256.New()
		h.Write(s2[:])
		h.Write(scramble)
		s3 := h.Sum(nil)
		out := make([]byte, len(s1))
		for i := range s1 {
			out[i] = s1[i] ^ s3[i]
		}
		return out
	}
	// mysql_native_password
	s1 := sha1.Sum([]byte(password))
	s2 := sha1.Sum(s1[:])
	h := sha1.New()
	h.Write(scramble)
	h.Write(s2[:])
	s3 := h.Sum(nil)
	out := make([]byte, len(s1))
	for i := range s1 {
		out[i] = s1[i] ^ s3[i]
	}
	return out
}

func encryptCachingSHA2Password(password string, scramble, pemKey []byte) ([]byte, error) {
	block, _ := pem.Decode(pemKey)
	if block == nil {
		return nil, errors.New("mysqldriver: invalid RSA public key PEM")
	}
	pubAny, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	pub, ok := pubAny.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("mysqldriver: non-RSA public key")
	}
	plain := append([]byte(password), 0)
	for i := range plain {
		plain[i] ^= scramble[i%len(scramble)]
	}
	return rsa.EncryptOAEP(sha1.New(), rand.Reader, pub, plain, nil)
}

func parseErrPacket(pkt []byte) error {
	if len(pkt) < 3 {
		return errors.New("mysqldriver: unknown server error")
	}
	code := binary.LittleEndian.Uint16(pkt[1:3])
	msgStart := 3
	if len(pkt) > 9 && pkt[3] == '#' {
		msgStart = 9
	}
	return fmt.Errorf("mysql error %d: %s", code, string(pkt[msgStart:]))
}

func readLenEncInt(b []byte) (uint64, int) {
	if len(b) == 0 {
		return 0, 0
	}
	switch b[0] {
	case 0xfc:
		if len(b) < 3 {
			return 0, len(b)
		}
		return uint64(binary.LittleEndian.Uint16(b[1:3])), 3
	case 0xfd:
		if len(b) < 4 {
			return 0, len(b)
		}
		return uint64(b[1]) | uint64(b[2])<<8 | uint64(b[3])<<16, 4
	case 0xfe:
		if len(b) < 9 {
			return 0, len(b)
		}
		return binary.LittleEndian.Uint64(b[1:9]), 9
	default:
		return uint64(b[0]), 1
	}
}

func appendLenEncInt(dst []byte, v uint64) []byte {
	switch {
	case v < 251:
		return append(dst, byte(v))
	case v < 1<<16:
		return append(dst, 0xfc, byte(v), byte(v>>8))
	case v < 1<<24:
		return append(dst, 0xfd, byte(v), byte(v>>8), byte(v>>16))
	default:
		dst = append(dst, 0xfe)
		return binary.LittleEndian.AppendUint64(dst, v)
	}
}

func mapFieldTypeToOID(ft byte, flags uint16) uint32 {
	switch ft {
	case fieldTypeTiny, fieldTypeShort, fieldTypeLong, fieldTypeLongLong, fieldTypeInt24, fieldTypeYear:
		return oidInt8
	case fieldTypeFloat, fieldTypeDouble:
		return oidFloat8
	case fieldTypeTimestamp, fieldTypeDateTime, fieldTypeDate:
		return oidTimestamptz
	case fieldTypeTinyBlob, fieldTypeMediumBlob, fieldTypeLongBlob, fieldTypeBlob:
		if flags&flagBinary != 0 {
			return oidBytea
		}
		return oidText
	default:
		return oidText
	}
}

func parseColumnDef(pkt []byte) colMeta {
	pos := 0
	skipLenEnc := func() []byte {
		l, n := readLenEncInt(pkt[pos:])
		pos += n
		if pos+int(l) > len(pkt) {
			pos = len(pkt)
			return nil
		}
		s := pkt[pos : pos+int(l)]
		pos += int(l)
		return s
	}
	_ = skipLenEnc()      // catalog
	_ = skipLenEnc()      // schema
	_ = skipLenEnc()      // table
	_ = skipLenEnc()      // org_table
	name := skipLenEnc()  // name
	_ = skipLenEnc()      // org_name
	pos++                 // fixed length fields marker (0x0c)
	pos += 2 + 4          // charset(2) + column_length(4)
	var ft byte
	var flags uint16
	if pos+3 <= len(pkt) {
		ft = pkt[pos]
		flags = binary.LittleEndian.Uint16(pkt[pos+1 : pos+3])
	}
	return colMeta{
		name:      string(name),
		fieldType: ft,
		flags:     flags,
		oid:       mapFieldTypeToOID(ft, flags),
	}
}

func (c *mysqlConn) getOrPrepare(ctx context.Context, query string) (*preparedStmt, bool, error) {
	if ps, ok := c.stmts[query]; ok {
		return ps, true, nil
	}
	c.setDeadline(ctx)
	c.seq = 0
	req := make([]byte, 1+len(query))
	req[0] = comStmtPrepare
	copy(req[1:], query)
	if err := c.writePacket(req); err != nil {
		return nil, false, err
	}

	pkt, err := c.readPacket()
	if err != nil {
		return nil, false, err
	}
	if len(pkt) == 0 || pkt[0] == pktERR {
		return nil, false, parseErrPacket(pkt)
	}
	if len(pkt) < 12 || pkt[0] != pktOK {
		return nil, false, errors.New("mysqldriver: invalid COM_STMT_PREPARE response")
	}
	stmtID := binary.LittleEndian.Uint32(pkt[1:5])
	numCols := binary.LittleEndian.Uint16(pkt[5:7])
	numParams := binary.LittleEndian.Uint16(pkt[7:9])

	if numParams > 0 {
		for range numParams {
			if _, err := c.readPacket(); err != nil {
				return nil, false, err
			}
		}
		if !c.deprecateEOF {
			if _, err := c.readPacket(); err != nil {
				return nil, false, err
			}
		}
	}

	var cols []colMeta
	if numCols > 0 {
		cols = make([]colMeta, numCols)
		for i := range numCols {
			cpkt, err := c.readPacket()
			if err != nil {
				return nil, false, err
			}
			cols[i] = parseColumnDef(cpkt)
		}
		if !c.deprecateEOF {
			if _, err := c.readPacket(); err != nil {
				return nil, false, err
			}
		}
	}

	ps := &preparedStmt{id: stmtID, numParams: numParams, cols: cols}
	if len(c.stmts) < maxPreparedPerConn {
		c.stmts[query] = ps
		return ps, true, nil
	}
	return ps, false, nil
}

func (c *mysqlConn) closeStmt(stmtID uint32) {
	c.seq = 0
	var pkt [5]byte
	pkt[0] = comStmtClose
	binary.LittleEndian.PutUint32(pkt[1:5], stmtID)
	_ = c.writePacket(pkt[:])
}

// writeStmtExecute writes a COM_STMT_EXECUTE ('0x17') binary packet in a single write.
func (c *mysqlConn) writeStmtExecute(stmtID uint32, args []any) error {
	c.seq = 0
	c.wbuf = c.wbuf[:0]
	// Reserve 4-byte MySQL packet header
	c.wbuf = append(c.wbuf, 0, 0, 0, 0)
	c.wbuf = append(c.wbuf, comStmtExecute)
	c.wbuf = binary.LittleEndian.AppendUint32(c.wbuf, stmtID)
	c.wbuf = append(c.wbuf, 0x00)       // flags: CURSOR_TYPE_NO_CURSOR
	c.wbuf = append(c.wbuf, 1, 0, 0, 0) // iteration_count = 1

	nArgs := len(args)
	if nArgs > 0 {
		nullBitmapLen := (nArgs + 7) / 8
		nullPos := len(c.wbuf)
		for range nullBitmapLen {
			c.wbuf = append(c.wbuf, 0)
		}
		c.wbuf = append(c.wbuf, 0x01) // new-params-bound-flag = 1

		// Parameter type metadata (2 bytes per param)
		typePos := len(c.wbuf)
		for range nArgs {
			c.wbuf = append(c.wbuf, 0, 0)
		}

		// Parameter binary values
		for i, arg := range args {
			if arg == nil {
				c.wbuf[nullPos+i/8] |= 1 << uint(i%8)
				c.wbuf[typePos+i*2] = fieldTypeNull
				continue
			}
			switch v := arg.(type) {
			case int:
				c.wbuf[typePos+i*2] = fieldTypeLongLong
				c.wbuf = binary.LittleEndian.AppendUint64(c.wbuf, uint64(v))
			case int64:
				c.wbuf[typePos+i*2] = fieldTypeLongLong
				c.wbuf = binary.LittleEndian.AppendUint64(c.wbuf, uint64(v))
			case int32:
				c.wbuf[typePos+i*2] = fieldTypeLong
				c.wbuf = binary.LittleEndian.AppendUint32(c.wbuf, uint32(v))
			case int16:
				c.wbuf[typePos+i*2] = fieldTypeShort
				c.wbuf = binary.LittleEndian.AppendUint16(c.wbuf, uint16(v))
			case int8:
				c.wbuf[typePos+i*2] = fieldTypeTiny
				c.wbuf = append(c.wbuf, byte(v))
			case uint:
				c.wbuf[typePos+i*2] = fieldTypeLongLong
				c.wbuf[typePos+i*2+1] = 0x80
				c.wbuf = binary.LittleEndian.AppendUint64(c.wbuf, uint64(v))
			case uint64:
				c.wbuf[typePos+i*2] = fieldTypeLongLong
				c.wbuf[typePos+i*2+1] = 0x80
				c.wbuf = binary.LittleEndian.AppendUint64(c.wbuf, v)
			case uint32:
				c.wbuf[typePos+i*2] = fieldTypeLong
				c.wbuf[typePos+i*2+1] = 0x80
				c.wbuf = binary.LittleEndian.AppendUint32(c.wbuf, v)
			case uint16:
				c.wbuf[typePos+i*2] = fieldTypeShort
				c.wbuf[typePos+i*2+1] = 0x80
				c.wbuf = binary.LittleEndian.AppendUint16(c.wbuf, v)
			case uint8:
				c.wbuf[typePos+i*2] = fieldTypeTiny
				c.wbuf[typePos+i*2+1] = 0x80
				c.wbuf = append(c.wbuf, v)
			case bool:
				c.wbuf[typePos+i*2] = fieldTypeTiny
				if v {
					c.wbuf = append(c.wbuf, 1)
				} else {
					c.wbuf = append(c.wbuf, 0)
				}
			case float64:
				c.wbuf[typePos+i*2] = fieldTypeDouble
				c.wbuf = binary.LittleEndian.AppendUint64(c.wbuf, math.Float64bits(v))
			case float32:
				c.wbuf[typePos+i*2] = fieldTypeFloat
				c.wbuf = binary.LittleEndian.AppendUint32(c.wbuf, math.Float32bits(v))
			case string:
				c.wbuf[typePos+i*2] = fieldTypeVarString
				c.wbuf = appendLenEncInt(c.wbuf, uint64(len(v)))
				c.wbuf = append(c.wbuf, v...)
			case []byte:
				if v == nil {
					c.wbuf[nullPos+i/8] |= 1 << uint(i%8)
					c.wbuf[typePos+i*2] = fieldTypeNull
				} else {
					c.wbuf[typePos+i*2] = fieldTypeBlob
					c.wbuf = appendLenEncInt(c.wbuf, uint64(len(v)))
					c.wbuf = append(c.wbuf, v...)
				}
			case time.Time:
				c.wbuf[typePos+i*2] = fieldTypeDateTime
				u := v.UTC()
				c.wbuf = append(c.wbuf, 11)
				c.wbuf = binary.LittleEndian.AppendUint16(c.wbuf, uint16(u.Year()))
				c.wbuf = append(c.wbuf, byte(u.Month()), byte(u.Day()), byte(u.Hour()), byte(u.Minute()), byte(u.Second()))
				c.wbuf = binary.LittleEndian.AppendUint32(c.wbuf, uint32(u.Nanosecond()/1000))
			default:
				s := fmt.Sprint(arg)
				c.wbuf[typePos+i*2] = fieldTypeVarString
				c.wbuf = appendLenEncInt(c.wbuf, uint64(len(s)))
				c.wbuf = append(c.wbuf, s...)
			}
		}
	}

	pktLen := len(c.wbuf) - 4
	c.wbuf[0] = byte(pktLen)
	c.wbuf[1] = byte(pktLen >> 8)
	c.wbuf[2] = byte(pktLen >> 16)
	c.wbuf[3] = c.seq
	c.seq++

	if _, err := c.conn.Write(c.wbuf); err != nil {
		c.bad = true
		return err
	}
	return nil
}

// parseBinaryRowInto decodes a MySQL Binary Protocol Resultset Row packet with ZERO allocations:
// strings/bytes slice directly into pkt (rbuf), while numeric/datetime values are converted
// into big-endian 8-byte slots inside numBuf so Korm's BinaryRows decoder reads them directly.
func parseBinaryRowInto(pkt []byte, cols []colMeta, dst []rawCol, numBuf [][8]byte) {
	nCols := len(cols)
	nullBitmapLen := (nCols + 7 + 2) / 8
	if len(pkt) < 1+nullBitmapLen {
		return
	}
	nullBitmap := pkt[1 : 1+nullBitmapLen]
	pos := 1 + nullBitmapLen

	for i := range nCols {
		bytePos := (i + 2) / 8
		bitPos := uint((i + 2) % 8)
		if nullBitmap[bytePos]&(1<<bitPos) != 0 {
			dst[i] = rawCol{data: nil, isNull: true}
			continue
		}
		ft := cols[i].fieldType
		unsigned := cols[i].flags&flagUnsigned != 0
		switch ft {
		case fieldTypeTiny:
			if pos+1 <= len(pkt) {
				var v int64
				if unsigned {
					v = int64(pkt[pos])
				} else {
					v = int64(int8(pkt[pos]))
				}
				binary.BigEndian.PutUint64(numBuf[i][:], uint64(v))
				dst[i] = rawCol{data: numBuf[i][:], isNull: false}
				pos++
			}
		case fieldTypeShort, fieldTypeYear:
			if pos+2 <= len(pkt) {
				var v int64
				if unsigned {
					v = int64(binary.LittleEndian.Uint16(pkt[pos : pos+2]))
				} else {
					v = int64(int16(binary.LittleEndian.Uint16(pkt[pos : pos+2])))
				}
				binary.BigEndian.PutUint64(numBuf[i][:], uint64(v))
				dst[i] = rawCol{data: numBuf[i][:], isNull: false}
				pos += 2
			}
		case fieldTypeLong, fieldTypeInt24:
			if pos+4 <= len(pkt) {
				var v int64
				if unsigned {
					v = int64(binary.LittleEndian.Uint32(pkt[pos : pos+4]))
				} else {
					v = int64(int32(binary.LittleEndian.Uint32(pkt[pos : pos+4])))
				}
				binary.BigEndian.PutUint64(numBuf[i][:], uint64(v))
				dst[i] = rawCol{data: numBuf[i][:], isNull: false}
				pos += 4
			}
		case fieldTypeLongLong:
			if pos+8 <= len(pkt) {
				v := binary.LittleEndian.Uint64(pkt[pos : pos+8])
				binary.BigEndian.PutUint64(numBuf[i][:], v)
				dst[i] = rawCol{data: numBuf[i][:], isNull: false}
				pos += 8
			}
		case fieldTypeFloat:
			if pos+4 <= len(pkt) {
				f := math.Float32frombits(binary.LittleEndian.Uint32(pkt[pos : pos+4]))
				binary.BigEndian.PutUint64(numBuf[i][:], math.Float64bits(float64(f)))
				dst[i] = rawCol{data: numBuf[i][:], isNull: false}
				pos += 4
			}
		case fieldTypeDouble:
			if pos+8 <= len(pkt) {
				f := math.Float64frombits(binary.LittleEndian.Uint64(pkt[pos : pos+8]))
				binary.BigEndian.PutUint64(numBuf[i][:], math.Float64bits(f))
				dst[i] = rawCol{data: numBuf[i][:], isNull: false}
				pos += 8
			}
		case fieldTypeDate, fieldTypeDateTime, fieldTypeTimestamp:
			if pos < len(pkt) {
				l := int(pkt[pos])
				pos++
				if l == 0 || pos+l > len(pkt) {
					if pos+l <= len(pkt) {
						pos += l
					}
					dst[i] = rawCol{data: nil, isNull: true}
					continue
				}
				var t time.Time
				if l >= 4 {
					yr := int(binary.LittleEndian.Uint16(pkt[pos : pos+2]))
					mo := time.Month(pkt[pos+2])
					dy := int(pkt[pos+3])
					var hr, mn, sc, us int
					if l >= 7 {
						hr = int(pkt[pos+4])
						mn = int(pkt[pos+5])
						sc = int(pkt[pos+6])
					}
					if l >= 11 {
						us = int(binary.LittleEndian.Uint32(pkt[pos+7 : pos+11]))
					}
					t = time.Date(yr, mo, dy, hr, mn, sc, us*1000, time.UTC)
				}
				pos += l
				usec := (t.Unix()-pgEpochUnixSec)*1_000_000 + int64(t.Nanosecond()/1000)
				binary.BigEndian.PutUint64(numBuf[i][:], uint64(usec))
				dst[i] = rawCol{data: numBuf[i][:], isNull: false}
			}
		case fieldTypeTime:
			if pos < len(pkt) {
				l := int(pkt[pos])
				pos++
				if l == 0 {
					dst[i] = rawCol{data: []byte("00:00:00"), isNull: false}
					continue
				}
				if pos+l > len(pkt) {
					dst[i] = rawCol{data: nil, isNull: true}
					continue
				}
				isNeg := pkt[pos] != 0
				var days, hr, mn, sc, us uint32
				if l >= 8 {
					days = binary.LittleEndian.Uint32(pkt[pos+1 : pos+5])
					hr = uint32(pkt[pos+5])
					mn = uint32(pkt[pos+6])
					sc = uint32(pkt[pos+7])
				}
				if l >= 12 {
					us = binary.LittleEndian.Uint32(pkt[pos+8 : pos+12])
				}
				pos += l
				totalHrs := days*24 + hr
				var s string
				if isNeg {
					if us > 0 {
						s = fmt.Sprintf("-%02d:%02d:%02d.%06d", totalHrs, mn, sc, us)
					} else {
						s = fmt.Sprintf("-%02d:%02d:%02d", totalHrs, mn, sc)
					}
				} else {
					if us > 0 {
						s = fmt.Sprintf("%02d:%02d:%02d.%06d", totalHrs, mn, sc, us)
					} else {
						s = fmt.Sprintf("%02d:%02d:%02d", totalHrs, mn, sc)
					}
				}
				dst[i] = rawCol{data: []byte(s), isNull: false}
			}
		default:
			// Length-encoded string/blob/decimal/JSON: zero-copy sub-slice into rbuf!
			l, n := readLenEncInt(pkt[pos:])
			pos += n
			if pos+int(l) <= len(pkt) {
				dst[i] = rawCol{data: pkt[pos : pos+int(l)], isNull: false}
				pos += int(l)
			}
		}
	}
}
