package sliver

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bishopfox/sliver/client/assets"
	"github.com/bishopfox/sliver/client/transport"
	"github.com/bishopfox/sliver/protobuf/clientpb"
	"github.com/bishopfox/sliver/protobuf/commonpb"
	"github.com/bishopfox/sliver/protobuf/rpcpb"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

type fakeRPCClient struct {
	rpcpb.SliverRPCClient
	version    *clientpb.Version
	versionErr error
}

func (f *fakeRPCClient) GetVersion(context.Context, *commonpb.Empty, ...grpc.CallOption) (*clientpb.Version, error) {
	return f.version, f.versionErr
}

func unusedGRPCConn(t *testing.T) *grpc.ClientConn {
	t.Helper()
	conn, err := grpc.NewClient("passthrough:///unused", grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("new fake gRPC connection: %v", err)
	}
	return conn
}

func stubConfig(t *testing.T) {
	t.Helper()
	original := readConfig
	readConfig = func(path string) (*assets.ClientConfig, error) {
		if path != "test.cfg" {
			return nil, fmt.Errorf("unexpected config path %q", path)
		}
		return &assets.ClientConfig{}, nil
	}
	t.Cleanup(func() { readConfig = original })
}

func TestClientDoLazyDialSingleflight(t *testing.T) {
	stubConfig(t)
	originalConnect, originalClose := mtlsConnect, closeGRPCConnection
	fake := &fakeRPCClient{}
	var dials, closes atomic.Int32
	mtlsConnect = func(*assets.ClientConfig) (rpcpb.SliverRPCClient, *grpc.ClientConn, error) {
		dials.Add(1)
		time.Sleep(20 * time.Millisecond)
		return fake, unusedGRPCConn(t), nil
	}
	closeGRPCConnection = func(*grpc.ClientConn) error {
		closes.Add(1)
		return nil
	}
	t.Cleanup(func() { mtlsConnect, closeGRPCConnection = originalConnect, originalClose })

	client := New("test.cfg")
	const goroutines = 16
	start := make(chan struct{})
	errs := make(chan error, goroutines)
	var wg sync.WaitGroup
	for range goroutines {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			errs <- client.Do(context.Background(), func(_ context.Context, rpc rpcpb.SliverRPCClient) error {
				if rpc != fake {
					return errors.New("callback received a different RPC client")
				}
				return nil
			})
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Errorf("Do: %v", err)
		}
	}
	if got := dials.Load(); got != 1 {
		t.Fatalf("dials = %d, want 1", got)
	}
	if err := client.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := client.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if got := closes.Load(); got != 1 {
		t.Fatalf("closes = %d, want 1", got)
	}
}

func TestClientReconnectClosesOldConnectionExactlyOnce(t *testing.T) {
	stubConfig(t)
	originalConnect, originalClose := mtlsConnect, closeGRPCConnection
	var dials, closes atomic.Int32
	mtlsConnect = func(*assets.ClientConfig) (rpcpb.SliverRPCClient, *grpc.ClientConn, error) {
		dials.Add(1)
		return &fakeRPCClient{version: &clientpb.Version{Major: 1, Minor: 7, Patch: 9}}, unusedGRPCConn(t), nil
	}
	closeGRPCConnection = func(*grpc.ClientConn) error {
		closes.Add(1)
		return nil
	}
	t.Cleanup(func() { mtlsConnect, closeGRPCConnection = originalConnect, originalClose })

	client := New("test.cfg")
	if err := client.Do(context.Background(), func(context.Context, rpcpb.SliverRPCClient) error { return nil }); err != nil {
		t.Fatalf("initial Do: %v", err)
	}
	version, err := client.Reconnect(context.Background())
	if err != nil {
		t.Fatalf("Reconnect: %v", err)
	}
	if version.GetPatch() != 9 {
		t.Fatalf("version patch = %d, want 9", version.GetPatch())
	}
	if got := closes.Load(); got != 1 {
		t.Fatalf("closes after reconnect = %d, want 1", got)
	}
	if err := client.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := client.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if got := dials.Load(); got != 2 {
		t.Fatalf("dials = %d, want 2", got)
	}
	if got := closes.Load(); got != 2 {
		t.Fatalf("total closes = %d, want 2", got)
	}
}

func TestClientReconnectFailureRecovery(t *testing.T) {
	stubConfig(t)
	originalConnect, originalClose := mtlsConnect, closeGRPCConnection
	var dials, closes atomic.Int32
	mtlsConnect = func(*assets.ClientConfig) (rpcpb.SliverRPCClient, *grpc.ClientConn, error) {
		attempt := dials.Add(1)
		if attempt == 2 {
			return nil, nil, errors.New("dial failed")
		}
		return &fakeRPCClient{version: &clientpb.Version{Major: 1}}, unusedGRPCConn(t), nil
	}
	closeGRPCConnection = func(*grpc.ClientConn) error {
		closes.Add(1)
		return nil
	}
	t.Cleanup(func() { mtlsConnect, closeGRPCConnection = originalConnect, originalClose })

	client := New("test.cfg")
	if err := client.Do(context.Background(), func(context.Context, rpcpb.SliverRPCClient) error { return nil }); err != nil {
		t.Fatalf("initial Do: %v", err)
	}
	if _, err := client.Reconnect(context.Background()); err == nil {
		t.Fatal("Reconnect succeeded, want dial failure")
	}
	if got := closes.Load(); got != 1 {
		t.Fatalf("closes after failed reconnect = %d, want 1", got)
	}
	if err := client.Do(context.Background(), func(context.Context, rpcpb.SliverRPCClient) error { return nil }); err != nil {
		t.Fatalf("Do after failed reconnect: %v", err)
	}
	if got := dials.Load(); got != 3 {
		t.Fatalf("dials = %d, want 3", got)
	}
	if err := client.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if got := closes.Load(); got != 2 {
		t.Fatalf("total closes = %d, want 2", got)
	}
}

func TestClientReconnectWaitsForWholeCallback(t *testing.T) {
	stubConfig(t)
	originalConnect, originalClose := mtlsConnect, closeGRPCConnection
	mtlsConnect = func(*assets.ClientConfig) (rpcpb.SliverRPCClient, *grpc.ClientConn, error) {
		return &fakeRPCClient{version: &clientpb.Version{}}, unusedGRPCConn(t), nil
	}
	closeGRPCConnection = func(*grpc.ClientConn) error { return nil }
	t.Cleanup(func() { mtlsConnect, closeGRPCConnection = originalConnect, originalClose })

	client := New("test.cfg")
	entered := make(chan struct{})
	release := make(chan struct{})
	callbackDone := make(chan struct{})
	go func() {
		defer close(callbackDone)
		_ = client.Do(context.Background(), func(context.Context, rpcpb.SliverRPCClient) error {
			close(entered)
			<-release
			return nil
		})
	}()
	<-entered
	reconnectDone := make(chan struct{})
	go func() {
		_, _ = client.Reconnect(context.Background())
		close(reconnectDone)
	}()
	select {
	case <-reconnectDone:
		t.Fatal("Reconnect finished while Do callback was still running")
	case <-time.After(20 * time.Millisecond):
	}
	close(release)
	<-callbackDone
	<-reconnectDone
	if err := client.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func TestDirectMTLSMode(t *testing.T) {
	_ = New("test.cfg")
	config := &assets.ClientConfig{WG: &assets.ClientWGConfig{Enabled: true}}
	if transport.MultiplayerConnectUsesWireGuard(config) {
		t.Fatal("New did not disable WireGuard wrapping")
	}
}
