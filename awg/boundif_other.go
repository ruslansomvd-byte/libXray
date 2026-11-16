//go:build !darwin

package awg

import "github.com/amnezia-vpn/amneziawg-go/v3/conn"

// bindToInterface: на Android приложение исключено из туннеля, привязка не нужна.
func bindToInterface(conn.Bind, string) error { return nil }

func newBind(string) conn.Bind { return conn.NewDefaultBind() }
