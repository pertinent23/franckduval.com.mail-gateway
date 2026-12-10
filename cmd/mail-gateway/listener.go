package main

import "net"

// listener associates a named network listener with its serving function.
type listener struct {
	name  string
	net   net.Listener
	serve func(net.Listener) error
}
