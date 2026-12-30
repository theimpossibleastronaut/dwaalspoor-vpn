//go:build !linux

package control

// sameUser cannot be checked here. On Windows only an administrator can read the
// command line of somebody else. On macOS the code is never on a command line.
// ponytail: on BSD "ps" shows it to everyone; there use "gui --print", or
// security.bsd.see_other_uids=0.
func sameUser(from, to string, uid int) bool { return true }
