//go:build !darwin

package directhttp

// Binding to an interface is only needed (and done) on Apple platforms.
func bindFD(int, string, int) error { return nil }
