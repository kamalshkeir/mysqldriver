package mysqldriver

import (
	"context"
	"errors"
	"runtime"
	"sync"
	"sync/atomic"
)

// DirectPool is a lock-free channel pool of raw TCP mysqlConn connections
// executing MySQL/MariaDB binary prepared statements directly (bypassing database/sql).
type DirectPool struct {
	cfg    dsnConfig
	idle   chan *mysqlConn
	sem    chan struct{}
	closed atomic.Bool
}

// OpenBinary opens a DirectPool to MySQL/MariaDB.
func OpenBinary(dsn string, maxConns int) (*DirectPool, error) {
	cfg, err := parseMySQLDSN(dsn)
	if err != nil {
		return nil, err
	}
	if maxConns <= 0 {
		maxConns = max(runtime.NumCPU()*4, 32)
	}
	p := &DirectPool{
		cfg:  cfg,
		idle: make(chan *mysqlConn, maxConns),
		sem:  make(chan struct{}, maxConns),
	}
	c, err := dialMySQLConn(context.Background(), cfg)
	if err != nil {
		return nil, err
	}
	p.sem <- struct{}{}
	p.idle <- c
	return p, nil
}

func (p *DirectPool) redialOrReleaseSem(ctx context.Context) (*mysqlConn, error) {
	c, err := dialMySQLConn(ctx, p.cfg)
	if err != nil {
		select {
		case <-p.sem:
		default:
		}
		return nil, err
	}
	return c, nil
}

func (p *DirectPool) acquire(ctx context.Context) (*mysqlConn, error) {
	if p.closed.Load() {
		return nil, errors.New("mysqldriver: pool is closed")
	}
	select {
	case c := <-p.idle:
		if c != nil && !c.bad && !c.closed {
			return c, nil
		}
		if c != nil {
			c.closeConn()
		}
		return p.redialOrReleaseSem(ctx)
	default:
	}

	select {
	case p.sem <- struct{}{}:
		return p.redialOrReleaseSem(ctx)
	default:
	}

	if ctx == nil {
		c := <-p.idle
		if c != nil && !c.bad && !c.closed {
			return c, nil
		}
		if c != nil {
			c.closeConn()
		}
		return p.redialOrReleaseSem(context.Background())
	}
	select {
	case c := <-p.idle:
		if c != nil && !c.bad && !c.closed {
			return c, nil
		}
		if c != nil {
			c.closeConn()
		}
		return p.redialOrReleaseSem(ctx)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (p *DirectPool) release(c *mysqlConn) {
	if c == nil {
		return
	}
	if c.bad || c.closed || p.closed.Load() {
		c.closeConn()
		select {
		case <-p.sem:
		default:
		}
		return
	}
	c.setDeadline(nil)
	select {
	case p.idle <- c:
	default:
		c.closeConn()
		select {
		case <-p.sem:
		default:
		}
	}
}

// Close closes all idle connections in the pool.
func (p *DirectPool) Close() error {
	if !p.closed.CompareAndSwap(false, true) {
		return nil
	}
	for {
		select {
		case c := <-p.idle:
			if c != nil {
				c.closeConn()
			}
		default:
			return nil
		}
	}
}

var mysqlRowsPool = sync.Pool{
	New: func() any {
		return &BinaryRows{}
	},
}

// BinaryRows is a zero-alloc streaming cursor over MySQL Binary Protocol Resultset Rows.
type BinaryRows struct {
	pool       *DirectPool
	conn       *mysqlConn
	ps         *preparedStmt
	cached     bool
	cols       []colMeta
	inlineCols [32]rawCol
	inlineNum  [32][8]byte
	curCols    []rawCol
	numBuf     [][8]byte
	done       bool
	closed     bool
	err        error
}

// QueryDirect is the duck-typed entry point used by Korm (0 alloc boxing).
func (p *DirectPool) QueryDirect(ctx context.Context, query string, args ...any) (any, error) {
	return p.QueryBinary(ctx, query, args...)
}

// QueryBinary executes a parameterized query using cached COM_STMT_PREPARE / COM_STMT_EXECUTE.
func (p *DirectPool) QueryBinary(ctx context.Context, query string, args ...any) (*BinaryRows, error) {
	c, err := p.acquire(ctx)
	if err != nil {
		return nil, err
	}
	ps, cached, err := c.getOrPrepare(ctx, query)
	if err != nil {
		p.release(c)
		return nil, err
	}

	c.setDeadline(ctx)
	if err := c.writeStmtExecute(ps.id, args); err != nil {
		if !cached {
			c.closeStmt(ps.id)
		}
		p.release(c)
		return nil, err
	}

	// Read column count packet.
	pkt, err := c.readPacket()
	if err != nil {
		if !cached {
			c.closeStmt(ps.id)
		}
		p.release(c)
		return nil, err
	}
	if len(pkt) == 0 || pkt[0] == pktERR {
		if !cached {
			c.closeStmt(ps.id)
		}
		p.release(c)
		return nil, parseErrPacket(pkt)
	}
	if pkt[0] == pktOK {
		// Empty result / OK packet.
		if !cached {
			c.closeStmt(ps.id)
		}
		br := mysqlRowsPool.Get().(*BinaryRows)
		br.pool = p
		br.conn = c
		br.ps = ps
		br.cached = true
		br.cols = ps.cols
		br.done = true
		br.closed = false
		br.err = nil
		return br, nil
	}

	colCount, _ := readLenEncInt(pkt)
	cols := ps.cols
	if len(cols) != int(colCount) {
		cols = make([]colMeta, colCount)
	}
	for i := range int(colCount) {
		cpkt, err := c.readPacket()
		if err != nil {
			if !cached {
				c.closeStmt(ps.id)
			}
			p.release(c)
			return nil, err
		}
		if len(ps.cols) != int(colCount) {
			cols[i] = parseColumnDef(cpkt)
		}
	}
	if !c.deprecateEOF {
		if _, err := c.readPacket(); err != nil {
			if !cached {
				c.closeStmt(ps.id)
			}
			p.release(c)
			return nil, err
		}
	}

	br := mysqlRowsPool.Get().(*BinaryRows)
	br.pool = p
	br.conn = c
	br.ps = ps
	br.cached = cached
	br.cols = cols
	if len(cols) <= len(br.inlineCols) {
		br.curCols = br.inlineCols[:len(cols)]
		br.numBuf = br.inlineNum[:len(cols)]
	} else {
		br.curCols = make([]rawCol, len(cols))
		br.numBuf = make([][8]byte, len(cols))
	}
	br.done = false
	br.closed = false
	br.err = nil
	return br, nil
}

// ColumnCount returns the number of result columns.
func (r *BinaryRows) ColumnCount() int { return len(r.cols) }

// ColumnInfo returns (name, oid, format=1) for column i.
func (r *BinaryRows) ColumnInfo(i int) (string, uint32, int16) {
	c := r.cols[i]
	return c.name, c.oid, 1
}

// Next advances to the next Binary Resultset Row with zero allocations.
func (r *BinaryRows) Next() bool {
	if r.done || r.closed || r.conn == nil {
		return false
	}
	pkt, err := r.conn.readPacket()
	if err != nil {
		r.err = err
		r.done = true
		return false
	}
	if len(pkt) == 0 {
		r.done = true
		return false
	}
	if pkt[0] == pktEOF {
		r.done = true
		return false
	}
	if pkt[0] == pktERR {
		r.err = parseErrPacket(pkt)
		r.done = true
		return false
	}
	parseBinaryRowInto(pkt, r.cols, r.curCols, r.numBuf)
	return true
}

// RawColumn returns the zero-copy sub-slice (or inline big-endian buffer) for column i.
func (r *BinaryRows) RawColumn(i int) ([]byte, bool) {
	rc := r.curCols[i]
	return rc.data, rc.isNull
}

// Err returns any error encountered during iteration.
func (r *BinaryRows) Err() error { return r.err }

// Close drains any remaining row packets, returns the connection to the pool, and recycles BinaryRows.
func (r *BinaryRows) Close() error {
	if r.closed {
		return nil
	}
	r.closed = true
	err := r.err
	if r.conn != nil {
		if !r.done && !r.conn.bad {
			for {
				pkt, nerr := r.conn.readPacket()
				if nerr != nil {
					if err == nil {
						err = nerr
					}
					break
				}
				if len(pkt) > 0 && (pkt[0] == pktEOF || pkt[0] == pktERR) {
					break
				}
			}
		}
		if !r.cached && r.ps != nil && !r.conn.bad {
			r.conn.closeStmt(r.ps.id)
		}
		r.pool.release(r.conn)
	}
	r.pool = nil
	r.conn = nil
	r.ps = nil
	r.cols = nil
	r.curCols = nil
	r.numBuf = nil
	r.err = nil
	mysqlRowsPool.Put(r)
	return err
}

// ExecBinary executes a parameterized INSERT/UPDATE/DELETE directly on MySQL/MariaDB
// and returns rowsAffected without database/sql overhead.
func (p *DirectPool) ExecBinary(ctx context.Context, query string, args ...any) (int64, error) {
	_, aff, err := p.ExecInsertBinary(ctx, query, args...)
	return aff, err
}

// ExecInsertBinary executes a parameterized INSERT/UPDATE/DELETE directly on MySQL/MariaDB
// and returns (lastInsertID, rowsAffected, err) without database/sql overhead.
func (p *DirectPool) ExecInsertBinary(ctx context.Context, query string, args ...any) (int64, int64, error) {
	c, err := p.acquire(ctx)
	if err != nil {
		return 0, 0, err
	}
	defer p.release(c)

	ps, cached, err := c.getOrPrepare(ctx, query)
	if err != nil {
		return 0, 0, err
	}
	if !cached {
		defer c.closeStmt(ps.id)
	}

	c.setDeadline(ctx)
	if err := c.writeStmtExecute(ps.id, args); err != nil {
		return 0, 0, err
	}

	pkt, err := c.readPacket()
	if err != nil {
		return 0, 0, err
	}
	if len(pkt) == 0 || pkt[0] == pktERR {
		return 0, 0, parseErrPacket(pkt)
	}
	if pkt[0] == pktOK && len(pkt) > 1 {
		aff, n1 := readLenEncInt(pkt[1:])
		lastID, _ := readLenEncInt(pkt[1+n1:])
		return int64(lastID), int64(aff), nil
	}
	return 0, 0, nil
}
