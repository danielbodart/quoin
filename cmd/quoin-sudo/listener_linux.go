package main

import (
	"errors"
	"flag"
	"fmt"
	"net"

	"github.com/danielbodart/quoin/sdnotify"
)

// remoteOnly: a Linux gate takes local and remote sudo, asking galley.
const remoteOnly = false

// defaultSocket is the Mac's, named in the usage text.
const defaultSocket = "/var/run/quoin-sudo/gate.sock"

// platform is serve's Linux part: systemd passes the socket.
type platform struct{}

func platformFlags(*flag.FlagSet) platform { return platform{} }

// check takes every setting on Linux.
func (platform) check(*config) error { return nil }

func (platform) listen() (*net.UnixListener, error) {
	fds, err := sdnotify.Listen()
	if err != nil {
		return nil, err
	}
	for _, fd := range fds {
		if fd.Name != "gate" {
			continue
		}
		ln, err := net.FileListener(fd.File)
		_ = fd.File.Close()
		if err != nil {
			return nil, fmt.Errorf("the gate socket systemd passed: %w", err)
		}
		ul, ok := ln.(*net.UnixListener)
		if !ok {
			return nil, fmt.Errorf("the gate socket systemd passed is a %T", ln)
		}
		return ul, nil
	}
	return nil, errors.New("systemd passed no socket named gate")
}

// ready tells systemd the gate serves.
func ready() error {
	if n := sdnotify.FromEnv(); n != nil {
		return n.Ready("serving")
	}
	return nil
}
