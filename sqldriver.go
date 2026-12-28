package mysqldriver

import (
	"context"
	"database/sql/driver"
	"encoding/binary"
	"io"
	"math"
	"strings"
	"time"
)

// Driver implements database/sql/driver.Driver (and Korm's duck-typed OpenDirectPool)
// using our native zero-dependency MySQL/MariaDB binary protocol.
type Driver struct{}

// Open implements database/sql/driver.Driver.
func (d *Driver) Open(dsn string) (driver.Conn, error) {
	cfg, err := parseMySQLDSN(dsn)
	if err != nil {
		return nil, err
	}
	mc, err := dialMySQLConn(context.Background(), cfg)
	if err != nil {
		return nil, err
	}
	return &sqlConn{mc: mc}, nil
}

// OpenDirectPool is detected by Korm via duck-typing (zero cross-imports).
func (d *Driver) OpenDirectPool(dsn string, maxConns int) (any, error) {
	return OpenBinary(dsn, maxConns)
}

type sqlConn struct {
	mc *mysqlConn
}

func (c *sqlConn) Prepare(query string) (driver.Stmt, error) {
	return c.PrepareContext(context.Background(), query)
}

func (c *sqlConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	if c.mc.closed || c.mc.bad {
		return nil, driver.ErrBadConn
	}
	ps, cached, err := c.mc.getOrPrepare(ctx, query)
	if err != nil {
		if c.mc.bad {
			return nil, driver.ErrBadConn
		}
		return nil, err
	}
	return &sqlStmt{c: c, ps: ps, cached: cached}, nil
}

func (c *sqlConn) Close() error {
	c.mc.closeConn()
	return nil
}

func (c *sqlConn) Begin() (driver.Tx, error) {
	return c.BeginTx(context.Background(), driver.TxOptions{})
}

func (c *sqlConn) BeginTx(ctx context.Context, _ driver.TxOptions) (driver.Tx, error) {
	if _, _, err := c.execSimple(ctx, "BEGIN"); err != nil {
		return nil, err
	}
	return &sqlTx{c: c}, nil
}

func (c *sqlConn) Ping(ctx context.Context) error {
	if c.mc.closed || c.mc.bad {
		return driver.ErrBadConn
	}
	c.mc.setDeadline(ctx)
	c.mc.seq = 0
	if err := c.mc.writePacket([]byte{0x0e}); err != nil { // COM_PING
		return driver.ErrBadConn
	}
	pkt, err := c.mc.readPacket()
	if err != nil {
		return driver.ErrBadConn
	}
	if len(pkt) > 0 && pkt[0] == pktERR {
		return parseErrPacket(pkt)
	}
	return nil
}

func (c *sqlConn) ResetSession(_ context.Context) error {
	if c.mc.closed || c.mc.bad {
		return driver.ErrBadConn
	}
	return nil
}

func (c *sqlConn) IsValid() bool {
	return !c.mc.closed && !c.mc.bad
}

func (c *sqlConn) execSimple(ctx context.Context, query string) (int64, int64, error) {
	if c.mc.closed || c.mc.bad {
		return 0, 0, driver.ErrBadConn
	}
	c.mc.setDeadline(ctx)
	c.mc.seq = 0
	req := make([]byte, 1+len(query))
	req[0] = comQuery
	copy(req[1:], query)
	if err := c.mc.writePacket(req); err != nil {
		return 0, 0, driver.ErrBadConn
	}
	pkt, err := c.mc.readPacket()
	if err != nil {
		return 0, 0, driver.ErrBadConn
	}
	if len(pkt) == 0 || pkt[0] == pktERR {
		return 0, 0, parseErrPacket(pkt)
	}
	if pkt[0] == pktOK && len(pkt) > 1 {
		aff, n1 := readLenEncInt(pkt[1:])
		lastID, _ := readLenEncInt(pkt[1+n1:])
		return int64(aff), int64(lastID), nil
	}
	return 0, 0, nil
}

func (c *sqlConn) ExecContext(ctx context.Context, query string, namedArgs []driver.NamedValue) (driver.Result, error) {
	if c.mc.closed || c.mc.bad {
		return nil, driver.ErrBadConn
	}
	// Arg-less DDL or multi-statement queries run via COM_QUERY.
	if len(namedArgs) == 0 && (strings.Contains(query, ";") || !strings.Contains(query, "?")) {
		aff, lastID, err := c.execSimple(ctx, query)
		if err != nil {
			return nil, err
		}
		return sqlResult{affected: aff, lastID: lastID}, nil
	}
	ps, cached, err := c.mc.getOrPrepare(ctx, query)
	if err != nil {
		if c.mc.bad {
			return nil, driver.ErrBadConn
		}
		return nil, err
	}
	if !cached {
		defer c.mc.closeStmt(ps.id)
	}
	return c.execPrepared(ctx, ps, namedValuesToAny(namedArgs))
}

func (c *sqlConn) QueryContext(ctx context.Context, query string, namedArgs []driver.NamedValue) (driver.Rows, error) {
	if c.mc.closed || c.mc.bad {
		return nil, driver.ErrBadConn
	}
	ps, cached, err := c.mc.getOrPrepare(ctx, query)
	if err != nil {
		if c.mc.bad {
			return nil, driver.ErrBadConn
		}
		return nil, err
	}
	return c.queryPrepared(ctx, ps, cached, namedValuesToAny(namedArgs))
}

func (c *sqlConn) execPrepared(ctx context.Context, ps *preparedStmt, args []any) (driver.Result, error) {
	c.mc.setDeadline(ctx)
	if err := c.mc.writeStmtExecute(ps.id, args); err != nil {
		return nil, driver.ErrBadConn
	}
	pkt, err := c.mc.readPacket()
	if err != nil {
		return nil, driver.ErrBadConn
	}
	if len(pkt) == 0 || pkt[0] == pktERR {
		return nil, parseErrPacket(pkt)
	}
	if pkt[0] == pktOK && len(pkt) > 1 {
		aff, n1 := readLenEncInt(pkt[1:])
		lastID, _ := readLenEncInt(pkt[1+n1:])
		return sqlResult{affected: int64(aff), lastID: int64(lastID)}, nil
	}
	return sqlResult{}, nil
}

func (c *sqlConn) queryPrepared(ctx context.Context, ps *preparedStmt, cached bool, args []any) (driver.Rows, error) {
	c.mc.setDeadline(ctx)
	if err := c.mc.writeStmtExecute(ps.id, args); err != nil {
		if !cached {
			c.mc.closeStmt(ps.id)
		}
		return nil, driver.ErrBadConn
	}
	pkt, err := c.mc.readPacket()
	if err != nil {
		if !cached {
			c.mc.closeStmt(ps.id)
		}
		return nil, driver.ErrBadConn
	}
	if len(pkt) == 0 || pkt[0] == pktERR {
		if !cached {
			c.mc.closeStmt(ps.id)
		}
		return nil, parseErrPacket(pkt)
	}
	if pkt[0] == pktOK {
		return &sqlRows{mc: c.mc, ps: ps, cached: cached, cols: ps.cols, done: true}, nil
	}
	colCount, _ := readLenEncInt(pkt)
	cols := ps.cols
	if len(cols) != int(colCount) {
		cols = make([]colMeta, colCount)
	}
	for i := range int(colCount) {
		cpkt, err := c.mc.readPacket()
		if err != nil {
			if !cached {
				c.mc.closeStmt(ps.id)
			}
			return nil, driver.ErrBadConn
		}
		if len(ps.cols) != int(colCount) {
			cols[i] = parseColumnDef(cpkt)
		}
	}
	if !c.mc.deprecateEOF {
		if _, err := c.mc.readPacket(); err != nil {
			if !cached {
				c.mc.closeStmt(ps.id)
			}
			return nil, driver.ErrBadConn
		}
	}
	return &sqlRows{
		mc:      c.mc,
		ps:      ps,
		cached:  cached,
		cols:    cols,
		curCols: make([]rawCol, len(cols)),
		numBuf:  make([][8]byte, len(cols)),
	}, nil
}

type sqlStmt struct {
	c      *sqlConn
	ps     *preparedStmt
	cached bool
}

func (s *sqlStmt) Close() error {
	if !s.cached && s.ps != nil && !s.c.mc.closed && !s.c.mc.bad {
		s.c.mc.closeStmt(s.ps.id)
	}
	return nil
}

func (s *sqlStmt) NumInput() int {
	if s.ps != nil {
		return int(s.ps.numParams)
	}
	return -1
}

func (s *sqlStmt) Exec(args []driver.Value) (driver.Result, error) {
	return s.c.execPrepared(context.Background(), s.ps, driverValuesToAny(args))
}

func (s *sqlStmt) ExecContext(ctx context.Context, args []driver.NamedValue) (driver.Result, error) {
	return s.c.execPrepared(ctx, s.ps, namedValuesToAny(args))
}

func (s *sqlStmt) Query(args []driver.Value) (driver.Rows, error) {
	return s.c.queryPrepared(context.Background(), s.ps, true, driverValuesToAny(args))
}

func (s *sqlStmt) QueryContext(ctx context.Context, args []driver.NamedValue) (driver.Rows, error) {
	return s.c.queryPrepared(ctx, s.ps, true, namedValuesToAny(args))
}

type sqlTx struct {
	c *sqlConn
}

func (tx *sqlTx) Commit() error {
	_, _, err := tx.c.execSimple(context.Background(), "COMMIT")
	return err
}

func (tx *sqlTx) Rollback() error {
	_, _, err := tx.c.execSimple(context.Background(), "ROLLBACK")
	return err
}

type sqlResult struct {
	affected int64
	lastID   int64
}

func (r sqlResult) LastInsertId() (int64, error) { return r.lastID, nil }
func (r sqlResult) RowsAffected() (int64, error) { return r.affected, nil }

type sqlRows struct {
	mc      *mysqlConn
	ps      *preparedStmt
	cached  bool
	cols    []colMeta
	curCols []rawCol
	numBuf  [][8]byte
	done    bool
	closed  bool
}

func (r *sqlRows) Columns() []string {
	names := make([]string, len(r.cols))
	for i, c := range r.cols {
		names[i] = c.name
	}
	return names
}

func (r *sqlRows) Close() error {
	if r.closed {
		return nil
	}
	r.closed = true
	if !r.done && !r.mc.bad {
		for {
			pkt, err := r.mc.readPacket()
			if err != nil || len(pkt) == 0 || (pkt[0] == pktEOF && len(pkt) < 9) || pkt[0] == pktERR {
				break
			}
		}
	}
	if !r.cached && r.ps != nil && !r.mc.bad {
		r.mc.closeStmt(r.ps.id)
	}
	r.mc.setDeadline(nil)
	return nil
}

func (r *sqlRows) Next(dest []driver.Value) error {
	if r.done || r.closed {
		return io.EOF
	}
	pkt, err := r.mc.readPacket()
	if err != nil {
		r.done = true
		return err
	}
	if len(pkt) == 0 || (pkt[0] == pktEOF && len(pkt) < 9) {
		r.done = true
		return io.EOF
	}
	if pkt[0] == pktERR {
		r.done = true
		return parseErrPacket(pkt)
	}
	parseBinaryRowInto(pkt, r.cols, r.curCols, r.numBuf)
	for i := 0; i < len(r.cols) && i < len(dest); i++ {
		if r.curCols[i].isNull {
			dest[i] = nil
			continue
		}
		data := r.curCols[i].data
		switch r.cols[i].oid {
		case oidInt8:
			if len(data) >= 8 {
				dest[i] = int64(binary.BigEndian.Uint64(data))
			}
		case oidFloat8:
			if len(data) >= 8 {
				dest[i] = math.Float64frombits(binary.BigEndian.Uint64(data))
			}
		case oidTimestamptz:
			if len(data) >= 8 {
				usec := int64(binary.BigEndian.Uint64(data))
				sec := pgEpochUnixSec + usec/1_000_000
				nsec := (usec % 1_000_000) * 1000
				if nsec < 0 {
					sec--
					nsec += 1_000_000_000
				}
				dest[i] = time.Unix(sec, nsec).UTC()
			}
		case oidBytea:
			cp := make([]byte, len(data))
			copy(cp, data)
			dest[i] = cp
		default:
			dest[i] = string(data)
		}
	}
	return nil
}

func namedValuesToAny(nv []driver.NamedValue) []any {
	if len(nv) == 0 {
		return nil
	}
	out := make([]any, len(nv))
	for i, v := range nv {
		out[i] = v.Value
	}
	return out
}

func driverValuesToAny(dv []driver.Value) []any {
	if len(dv) == 0 {
		return nil
	}
	out := make([]any, len(dv))
	for i, v := range dv {
		out[i] = v
	}
	return out
}
