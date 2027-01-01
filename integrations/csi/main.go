// SPDX-License-Identifier: MPL-2.0
//go:build linux || darwin

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	rspass "github.com/iishabakaev/rs-pass/sdk/go"
	"google.golang.org/grpc"
	csi "sigs.k8s.io/secrets-store-csi-driver/provider/v1alpha1"
)

func main() {
	socket := flag.String("socket", "/etc/kubernetes/secrets-store-csi-providers/rs-pass.sock", "Unix socket path")
	endpoint := flag.String("endpoint", "", "fixed connect origin")
	allowHTTP := flag.Bool("allow-http", false, "permit plaintext HTTP on a trusted network")
	flag.Parse()
	options := rspass.Options{AllowHTTP: *allowHTTP}
	probe, err := rspass.New(*endpoint, "configuration-check", options)
	if err != nil {
		fmt.Fprintln(os.Stderr, "invalid connect endpoint")
		os.Exit(1)
	}
	probe.Close()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := serve(ctx, *socket, &provider{endpoint: *endpoint, options: options}); err != nil {
		fmt.Fprintln(os.Stderr, "cannot serve rs-pass CSI socket")
		os.Exit(1)
	}
}

func serve(ctx context.Context, socket string, provider *provider) error {
	lock, err := os.OpenFile(socket+".lock", os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return err
	}
	if err := removeStaleSocket(socket); err != nil {
		return err
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		return err
	}
	defer listener.Close()
	if err := os.Chmod(socket, 0o600); err != nil {
		return err
	}
	server := grpc.NewServer(grpc.MaxRecvMsgSize(256 << 10))
	csi.RegisterCSIDriverProviderServer(server, provider)
	stop := context.AfterFunc(ctx, server.Stop)
	defer stop()
	return server.Serve(listener)
}

func removeStaleSocket(path string) error {
	stat, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || stat.Mode()&os.ModeSocket == 0 {
		return errors.New("socket path is occupied")
	}
	connection, err := net.DialTimeout("unix", path, time.Second)
	if err == nil {
		connection.Close()
	}
	if !errors.Is(err, syscall.ECONNREFUSED) {
		return errors.New("socket may still be active")
	}
	return os.Remove(path)
}
