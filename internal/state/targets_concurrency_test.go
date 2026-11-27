package state

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"modernc.org/sqlite"
)

// targetInsertBarrier makes the former SELECT-then-INSERT race deterministic.
// Non-transactional target inserts wait until the test releases them; the real
// single-connection Store provides the same transaction serialization that
// transactionMu supplies to this two-connection test harness.
type targetInsertBarrier struct {
	arrived chan struct{}
	release chan struct{}
	once    sync.Once
}

func newTargetInsertBarrier() *targetInsertBarrier {
	return &targetInsertBarrier{arrived: make(chan struct{}, 2), release: make(chan struct{})}
}

func (b *targetInsertBarrier) wait() {
	b.arrived <- struct{}{}
	<-b.release
}

func (b *targetInsertBarrier) unblock() {
	b.once.Do(func() { close(b.release) })
}

type targetRaceConnector struct {
	dsn           string
	base          *sqlite.Driver
	barrier       *targetInsertBarrier
	transactionMu *sync.Mutex
}

func (c *targetRaceConnector) Connect(context.Context) (driver.Conn, error) {
	connection, err := c.base.Open(c.dsn)
	if err != nil {
		return nil, err
	}
	return &targetRaceConn{Conn: connection, barrier: c.barrier, transactionMu: c.transactionMu}, nil
}

func (c *targetRaceConnector) Driver() driver.Driver { return c.base }

type targetRaceConn struct {
	driver.Conn
	barrier       *targetInsertBarrier
	transactionMu *sync.Mutex
	inTx          bool
}

func (c *targetRaceConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	if strings.HasPrefix(query, "INSERT INTO targets") && !c.inTx {
		c.barrier.wait()
	}
	execer, ok := c.Conn.(driver.ExecerContext)
	if !ok {
		return nil, fmt.Errorf("SQLite connection does not implement ExecerContext")
	}
	return execer.ExecContext(ctx, query, args)
}

func (c *targetRaceConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	queryer, ok := c.Conn.(driver.QueryerContext)
	if !ok {
		return nil, fmt.Errorf("SQLite connection does not implement QueryerContext")
	}
	return queryer.QueryContext(ctx, query, args)
}

func (c *targetRaceConn) BeginTx(ctx context.Context, options driver.TxOptions) (driver.Tx, error) {
	c.transactionMu.Lock()
	beginner, ok := c.Conn.(driver.ConnBeginTx)
	if !ok {
		c.transactionMu.Unlock()
		return nil, fmt.Errorf("SQLite connection does not implement ConnBeginTx")
	}
	tx, err := beginner.BeginTx(ctx, options)
	if err != nil {
		c.transactionMu.Unlock()
		return nil, err
	}
	c.inTx = true
	return &targetRaceTx{Tx: tx, connection: c}, nil
}

type targetRaceTx struct {
	driver.Tx
	connection *targetRaceConn
}

func (tx *targetRaceTx) Commit() error {
	err := tx.Tx.Commit()
	tx.connection.inTx = false
	tx.connection.transactionMu.Unlock()
	return err
}

func (tx *targetRaceTx) Rollback() error {
	err := tx.Tx.Rollback()
	tx.connection.inTx = false
	tx.connection.transactionMu.Unlock()
	return err
}

func openTargetRaceStore(t *testing.T, barrier *targetInsertBarrier) *Store {
	t.Helper()
	connector := &targetRaceConnector{
		dsn: filepath.Join(t.TempDir(), "race.db"), base: &sqlite.Driver{}, barrier: barrier, transactionMu: &sync.Mutex{},
	}
	db := sql.OpenDB(connector)
	db.SetMaxOpenConns(2)
	db.SetMaxIdleConns(2)
	if _, err := db.Exec(schema); err != nil {
		_ = db.Close()
		t.Fatalf("create race-test schema: %v", err)
	}
	store := &Store{db: db}
	t.Cleanup(func() {
		barrier.unblock()
		_ = store.Close()
	})
	return store
}

type targetCallResult struct {
	update   TargetUpdate
	accessID int64
	err      error
}

func waitTargetCall(t *testing.T, results <-chan targetCallResult) targetCallResult {
	t.Helper()
	select {
	case result := <-results:
		return result
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for target operation")
		return targetCallResult{}
	}
}

func TestStateConcurrentPublicAddTargetReturnsSameID(t *testing.T) {
	barrier := newTargetInsertBarrier()
	store := openTargetRaceStore(t, barrier)
	ctx := context.Background()
	firstResults := make(chan targetCallResult, 1)
	go func() {
		update, err := store.AddTarget(ctx, Target{Hostname: "shared", AccessLevel: "user", Notes: "first"})
		firstResults <- targetCallResult{update: update, err: err}
	}()

	var first *targetCallResult
	select {
	case <-barrier.arrived:
		// The old non-transactional writer is paused before its INSERT.
	case result := <-firstResults:
		// A transactional writer may legitimately commit before the second call.
		first = &result
	case <-time.After(5 * time.Second):
		t.Fatal("timed out starting first public target write")
	}
	secondResults := make(chan targetCallResult, 1)
	go func() {
		update, err := store.AddTarget(ctx, Target{Hostname: "shared", AccessLevel: "admin", Notes: "second"})
		secondResults <- targetCallResult{update: update, err: err}
	}()
	if first == nil {
		select {
		case <-barrier.arrived:
			// Both old writers have now observed the hostname as absent.
		case result := <-secondResults:
			t.Fatalf("second writer completed before the paused first writer: %#v", result)
		case <-time.After(5 * time.Second):
			t.Fatal("timed out interleaving public target writes")
		}
		barrier.unblock()
	}
	if first == nil {
		result := waitTargetCall(t, firstResults)
		first = &result
	}
	second := waitTargetCall(t, secondResults)
	if first.err != nil || second.err != nil {
		t.Fatalf("concurrent AddTarget errors: first=%v second=%v", first.err, second.err)
	}
	if first.update.TargetID == 0 || first.update.TargetID != second.update.TargetID {
		t.Fatalf("concurrent AddTarget IDs = %d and %d, want one shared ID", first.update.TargetID, second.update.TargetID)
	}
	targets, err := store.ListTargets(ctx)
	if err != nil || len(targets) != 1 {
		t.Fatalf("concurrent AddTarget rows = %#v, %v; want exactly one", targets, err)
	}
}

func TestStateConcurrentAutomaticTargetsReturnSameID(t *testing.T) {
	barrier := newTargetInsertBarrier()
	store := openTargetRaceStore(t, barrier)
	ctx := context.Background()
	firstResults := make(chan targetCallResult, 1)
	go func() {
		update, err := store.UpsertTarget(ctx, Target{Hostname: "shared", IP: "192.0.2.10", AccessLevel: "user", Notes: "first"})
		firstResults <- targetCallResult{update: update, err: err}
	}()

	var first *targetCallResult
	select {
	case <-barrier.arrived:
		// The first old non-transactional writer is paused before INSERT.
	case result := <-firstResults:
		first = &result
	case <-time.After(5 * time.Second):
		t.Fatal("timed out starting first automatic target write")
	}
	secondResults := make(chan targetCallResult, 1)
	go func() {
		update, err := store.UpsertTarget(ctx, Target{Hostname: "shared", OS: "windows", AccessLevel: "system", Notes: "second"})
		secondResults <- targetCallResult{update: update, err: err}
	}()
	if first == nil {
		select {
		case <-barrier.arrived:
			// Both old writers observed no row before either INSERT.
		case result := <-secondResults:
			t.Fatalf("second automatic writer completed before paused first: %#v", result)
		case <-time.After(5 * time.Second):
			t.Fatal("timed out interleaving automatic target writes")
		}
		barrier.unblock()
		result := waitTargetCall(t, firstResults)
		first = &result
	}
	second := waitTargetCall(t, secondResults)
	if first.err != nil || second.err != nil {
		t.Fatalf("automatic target errors: first=%v second=%v", first.err, second.err)
	}
	if first.update.TargetID == 0 || first.update.TargetID != second.update.TargetID {
		t.Fatalf("automatic target IDs = %d and %d, want one shared ID", first.update.TargetID, second.update.TargetID)
	}
	targets, err := store.ListTargets(ctx)
	if err != nil || len(targets) != 1 {
		t.Fatalf("automatic target rows = %#v, %v; want exactly one", targets, err)
	}
}

func TestStateConcurrentPublicAndAutomaticTargetReturnsSameID(t *testing.T) {
	barrier := newTargetInsertBarrier()
	store := openTargetRaceStore(t, barrier)
	ctx := context.Background()
	publicResults := make(chan targetCallResult, 1)
	go func() {
		update, err := store.AddTarget(ctx, Target{Hostname: "shared", AccessLevel: "user", Notes: "public"})
		publicResults <- targetCallResult{update: update, err: err}
	}()

	var public *targetCallResult
	select {
	case <-barrier.arrived:
		// The old public writer observed no row and is paused before INSERT.
	case result := <-publicResults:
		public = &result
	case <-time.After(5 * time.Second):
		t.Fatal("timed out starting public target write")
	}
	automaticResults := make(chan targetCallResult, 1)
	go func() {
		update, accessID, err := store.RegisterSessionTarget(ctx, Target{Hostname: "shared", AccessLevel: "system", Notes: "automatic"}, "session-1", "auto_discover", "active")
		automaticResults <- targetCallResult{update: update, accessID: accessID, err: err}
	}()
	automatic := waitTargetCall(t, automaticResults)
	if public == nil {
		// Let the old public writer insert after the automatic transaction commits.
		barrier.unblock()
		result := waitTargetCall(t, publicResults)
		public = &result
	}
	if public.err != nil || automatic.err != nil {
		t.Fatalf("public/automatic target errors: public=%v automatic=%v", public.err, automatic.err)
	}
	if public.update.TargetID == 0 || public.update.TargetID != automatic.update.TargetID || automatic.accessID == 0 {
		t.Fatalf("public/automatic result = %#v / %#v, want shared target and access IDs", public, automatic)
	}
	targets, err := store.ListTargets(ctx)
	if err != nil || len(targets) != 1 {
		t.Fatalf("public/automatic target rows = %#v, %v; want exactly one", targets, err)
	}
	access, err := store.ListAccess(ctx)
	if err != nil || len(access) != 1 {
		t.Fatalf("public/automatic access rows = %#v, %v; want exactly one", access, err)
	}
}
