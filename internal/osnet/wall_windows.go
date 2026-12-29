package osnet

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The structures of fwpmtypes.h and fwptypes.h, for 64-bit Windows. The test
// compares every offset with the values a C compiler gives.

type fwValue struct {
	kind uint32
	_    uint32
	v    uintptr // the value itself, or a pointer to it
}
type fwCondition struct {
	field windows.GUID
	match uint32
	_     uint32
	value fwValue
}
type fwFilter struct {
	key          windows.GUID
	name, desc   *uint16
	flags        uint32
	provider     *windows.GUID
	dataSize     uint32
	data         *byte
	layer, sub   windows.GUID
	weight       fwValue
	count        uint32
	conditions   *fwCondition
	action       uint32
	actionFilter windows.GUID
	context      [2]uint64
	reserved     *windows.GUID
	id           uint64
	effective    fwValue
}
type fwSublayer struct {
	key        windows.GUID
	name, desc *uint16
	flags      uint32
	provider   *windows.GUID
	dataSize   uint32
	data       *byte
	weight     uint16
}
type fwBlob struct {
	size uint32
	data *byte
}
type fwNet4 struct{ addr, mask uint32 } // in the order of this computer, not of the network
type fwNet6 struct {
	addr [16]byte
	bits uint8
}

const (
	fwUint8, fwUint16, fwUint32, fwUint64 = 1, 2, 3, 4
	fwBlobKind, fwNet4Kind, fwNet6Kind    = 12, 0x100, 0x101
	fwEqual, fwFlagsSet                   = 0, 6
	fwIsLoopback                          = 1
	fwBlock, fwPermit                     = 0x1001, 0x1002
	fwNotFound, fwNoSublayer              = 0x80320003, 0x80320007
	rpcWinNT                              = 10
)

func g(a uint32, b, c uint16, d uint64) windows.GUID {
	return windows.GUID{Data1: a, Data2: b, Data3: c, Data4: [8]byte(binary.BigEndian.AppendUint64(nil, d))}
}

var (
	layerOut4 = g(0xc38d57d1, 0x05a7, 0x4c33, 0x904f7fbceee60e82) // FWPM_LAYER_ALE_AUTH_CONNECT_V4
	layerOut6 = g(0x4a72393b, 0x319f, 0x44bc, 0x84c3ba54dcb3b6b4) // FWPM_LAYER_ALE_AUTH_CONNECT_V6
	layerIn4  = g(0xe1cd9fe7, 0xf4b5, 0x4273, 0x96c0592e487b8650) // FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4
	layerIn6  = g(0xa3b42c97, 0x9f04, 0x4672, 0xb87ecee9c483257f) // FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6

	onApp    = g(0xd78e1e87, 0x8644, 0x4ea5, 0x9437d809ecefc971) // FWPM_CONDITION_ALE_APP_ID
	onIface  = g(0x4cd62a49, 0x59c3, 0x4969, 0xb7f3bda5d32890a4) // FWPM_CONDITION_IP_LOCAL_INTERFACE
	onRemote = g(0xb235ae9a, 0x1d64, 0x49b8, 0xa44c5ff3d9095045) // FWPM_CONDITION_IP_REMOTE_ADDRESS
	onProto  = g(0x3971ef2b, 0x623e, 0x4f9a, 0x8cb16e79b806b9a7) // FWPM_CONDITION_IP_PROTOCOL
	onLPort  = g(0x0c1ba1af, 0x5765, 0x453f, 0xaf22a8f791ac775b) // FWPM_CONDITION_IP_LOCAL_PORT
	onRPort  = g(0xc35a604d, 0xd22b, 0x4e1a, 0x91b468f674ee674b) // FWPM_CONDITION_IP_REMOTE_PORT
	onFlags  = g(0x632ce23b, 0x5167, 0x435c, 0x86d7e903684aa80c) // FWPM_CONDITION_FLAGS

	wallLayer = g(0xd7aa1600, 0x4e1d, 0x4c0a, 0x9a5afd5a11223344)
	fwpuclnt  = windows.NewLazySystemDLL("fwpuclnt.dll")
)

// wallKey numbers our filters, so that a new start finds the ones of before.
func wallKey(i int) windows.GUID {
	k := wallLayer
	k.Data1 += uint32(i) + 1
	return k
}

const maxWall = 100

func fw(name string, args ...uintptr) error {
	p := fwpuclnt.NewProc(name)
	if err := p.Find(); err != nil {
		return err
	}
	if r, _, _ := p.Call(args...); r != 0 {
		return fmt.Errorf("%s: %w", name, windows.Errno(r))
	}
	return nil
}

// wallChange runs f in one transaction: all rules change at the same moment, or
// none does. The rules are not bound to our process, so they stay when we
// crash. They are gone after a restart of Windows.
func wallChange(f func(engine uintptr) error) error {
	var engine uintptr
	if err := fw("FwpmEngineOpen0", 0, rpcWinNT, 0, 0, uintptr(unsafe.Pointer(&engine))); err != nil {
		return err
	}
	defer fw("FwpmEngineClose0", engine)
	if err := fw("FwpmTransactionBegin0", engine, 0); err != nil {
		return err
	}
	if err := errors.Join(wallClear(engine), f(engine)); err != nil {
		fw("FwpmTransactionAbort0", engine)
		return err
	}
	return fw("FwpmTransactionCommit0", engine)
}

func wallClear(engine uintptr) error {
	gone := func(err error) error {
		if errors.Is(err, windows.Errno(fwNotFound)) || errors.Is(err, windows.Errno(fwNoSublayer)) {
			return nil
		}
		return err
	}
	for i := range maxWall {
		k := wallKey(i)
		if err := gone(fw("FwpmFilterDeleteByKey0", engine, uintptr(unsafe.Pointer(&k)))); err != nil {
			return err
		}
	}
	return gone(fw("FwpmSubLayerDeleteByKey0", engine, uintptr(unsafe.Pointer(&wallLayer))))
}

// wallDown removes the kill switch.
func wallDown() error { return wallChange(func(uintptr) error { return nil }) }

// ownNames gives the path of our program as it was started, and the full one.
// Windows compares the path of a program as text, while a folder can have two
// names: C:\Users\RUNNER~1 is C:\Users\runneradmin. With only the short one, the
// kill switch blocks ourselves too.
func ownNames(exe string) []string {
	if long, err := filepath.EvalSymlinks(exe); err == nil && !strings.EqualFold(long, exe) {
		return []string{exe, long}
	}
	return []string{exe}
}

// wallUp blocks everything that does not go through the interface with this id.
func wallUp(luid uint64) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	var apps []*fwBlob
	for _, name := range ownNames(exe) {
		path, err := windows.UTF16PtrFromString(name)
		if err != nil {
			return err
		}
		var app *fwBlob
		if err := fw("FwpmGetAppIdFromFileName0", uintptr(unsafe.Pointer(path)), uintptr(unsafe.Pointer(&app))); err != nil {
			return err
		}
		if app == nil {
			return errors.New("Windows does not know our own program")
		}
		defer fw("FwpmFreeMemory0", uintptr(unsafe.Pointer(&app)))
		apps = append(apps, app)
	}
	return wallChange(func(engine uintptr) error {
		title, _ := windows.UTF16PtrFromString("dwaalspoor-vpn kill switch")
		sub := &fwSublayer{key: wallLayer, name: title, weight: 0xffff}
		if err := fw("FwpmSubLayerAdd0", engine, uintptr(unsafe.Pointer(sub)), 0); err != nil {
			return err
		}
		n := 0
		for _, r := range wallRules() {
			for _, l := range []struct {
				layer  windows.GUID
				v4, in bool
			}{{layerOut4, true, false}, {layerIn4, true, true}, {layerOut6, false, false}, {layerIn6, false, true}} {
				if l.in && !r.in || l.v4 && !r.v4 || !l.v4 && !r.v6 {
					continue
				}
				if err := wallAdd(engine, wallKey(n), l.layer, r, apps, &luid); err != nil {
					return fmt.Errorf("%s: %w", r.name, err)
				}
				n++
			}
		}
		if n > maxWall {
			return errors.New("too many rules")
		}
		return nil
	})
}

func wallAdd(engine uintptr, key, layer windows.GUID, r wallRule, apps []*fwBlob, luid *uint64) error {
	conds, keep := wallConditions(r, apps, luid)
	name, err := windows.UTF16PtrFromString("dwaalspoor-vpn: " + r.name)
	if err != nil {
		return err
	}
	f := &fwFilter{key: key, name: name, layer: layer, sub: wallLayer, weight: fwValue{kind: fwUint8, v: uintptr(r.weight)}, count: uint32(len(conds)), action: fwBlock}
	if r.permit {
		f.action = fwPermit
	}
	if len(conds) > 0 {
		f.conditions = &conds[0]
	}
	var id uint64
	err = fw("FwpmFilterAdd0", engine, uintptr(unsafe.Pointer(f)), 0, uintptr(unsafe.Pointer(&id)))
	runtime.KeepAlive(keep)
	runtime.KeepAlive(conds)
	return err
}

// wallConditions translates one rule. keep holds what the conditions point to:
// the garbage collector does not see through a uintptr.
func wallConditions(r wallRule, apps []*fwBlob, luid *uint64) (c []fwCondition, keep []any) {
	add := func(field windows.GUID, match, kind uint32, v uintptr) {
		c = append(c, fwCondition{field: field, match: match, value: fwValue{kind: kind, v: v}})
	}
	if r.self {
		for _, app := range apps { // the same field more than once means "one of these"
			add(onApp, fwEqual, fwBlobKind, uintptr(unsafe.Pointer(app)))
		}
	}
	if r.loop {
		add(onFlags, fwFlagsSet, fwUint32, fwIsLoopback)
	}
	if r.tun {
		add(onIface, fwEqual, fwUint64, uintptr(unsafe.Pointer(luid)))
		keep = append(keep, luid)
	}
	if r.proto != 0 {
		add(onProto, fwEqual, fwUint8, uintptr(r.proto))
	}
	if r.local != 0 {
		add(onLPort, fwEqual, fwUint16, uintptr(r.local))
	}
	if r.remote != 0 {
		add(onRPort, fwEqual, fwUint16, uintptr(r.remote))
	}
	for _, p := range r.nets { // one of these, too
		if p.Addr().Is4() {
			n := &fwNet4{binary.BigEndian.Uint32(p.Addr().AsSlice()), ^uint32(0) << (32 - p.Bits())}
			keep = append(keep, n)
			add(onRemote, fwEqual, fwNet4Kind, uintptr(unsafe.Pointer(n)))
		} else {
			n := &fwNet6{p.Addr().As16(), uint8(p.Bits())}
			keep = append(keep, n)
			add(onRemote, fwEqual, fwNet6Kind, uintptr(unsafe.Pointer(n)))
		}
	}
	return
}
