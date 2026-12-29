package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path"
	"unicode/utf16"
)

// Windows shows an icon, a name and a version for a program, and reads how it wants to
// be treated from a manifest. All of that is in a section with resources, which Go does
// not make. So we add it to the finished program.

type resource struct {
	kind, id uint32
	data     []byte
}

func append16(b []byte, v ...any) []byte {
	for _, x := range v {
		if s, ok := x.(string); ok {
			x = append(utf16.Encode([]rune(s)), 0)
		}
		b, _ = binary.Append(b, binary.LittleEndian, x)
	}
	return b
}

func align(n, to uint32) uint32 { return (n + to - 1) / to * to }

func pad(b []byte, to uint32) []byte {
	return append(b, make([]byte, align(uint32(len(b)), to)-uint32(len(b)))...)
}

// branded adds the icon, the version and maybe a manifest to a Windows program.
func branded(exe []byte, version, about, name string, manifest []byte) ([]byte, error) {
	ico, err := os.ReadFile("packaging/desktop/dwaalspoor.ico")
	if err != nil {
		return nil, err
	}
	// An .ico file is a list of pictures. In a program the list is a resource of its
	// own, with the number of a picture where the file has its place.
	n := uint32(binary.LittleEndian.Uint16(ico[4:]))
	list := append([]byte{}, ico[:6]...)
	var res []resource
	for i := range n {
		e := ico[6+16*i:][:16]
		size, at := binary.LittleEndian.Uint32(e[8:]), binary.LittleEndian.Uint32(e[12:])
		res = append(res, resource{3, i + 1, ico[at : at+size]})
		list = append16(append(list, e[:12]...), uint16(i+1))
	}
	res = append(res, resource{14, 1, list}, resource{16, 1, versionInfo(version, about, name)})
	if manifest != nil {
		res = append(res, resource{24, 1, manifest})
	}
	return withResources(exe, res)
}

// versionInfo is a tree of blocks: length, length of the value, text or not, name, value.
func versionInfo(version, about, name string) []byte {
	block := func(key string, text uint16, value []byte, units int, kids ...[]byte) []byte {
		b := pad(append16(nil, uint16(0), uint16(units), text, key), 4)
		b = append(b, value...)
		for _, k := range kids {
			b = append(pad(b, 4), k...)
		}
		binary.LittleEndian.PutUint16(b, uint16(len(b)))
		return b
	}
	var v [3]uint16
	fmt.Sscanf(version, "%d.%d.%d", &v[0], &v[1], &v[2])
	hi, lo := uint32(v[0])<<16|uint32(v[1]), uint32(v[2])<<16
	fixed := append16(nil, []uint32{0xfeef04bd, 0x10000, hi, lo, hi, lo, 0x3f, 0, 0x40004, 1, 0, 0, 0})
	var texts [][]byte
	for _, x := range [][2]string{{"CompanyName", "The Impossible Astronaut"}, {"FileDescription", about}, {"FileVersion", version}, {"LegalCopyright", "MIT License"},
		{"OriginalFilename", name}, {"ProductName", "Dwaalspoor VPN"}, {"ProductVersion", version}} {
		s := append16(nil, x[1])
		texts = append(texts, block(x[0], 1, s, len(s)/2))
	}
	return block("VS_VERSION_INFO", 0, fixed, len(fixed),
		block("StringFileInfo", 1, nil, 0, block("040904b0", 1, nil, 0, texts...)),
		block("VarFileInfo", 1, nil, 0, block("Translation", 0, append16(nil, uint16(0x409), uint16(0x4b0)), 4)))
}

// withResources adds a section .rsrc. The resources must be sorted by kind and id.
func withResources(exe []byte, res []resource) ([]byte, error) {
	le := binary.LittleEndian
	if len(exe) < 0x40 || string(exe[:2]) != "MZ" {
		return nil, errors.New("not a Windows program")
	}
	pe := le.Uint32(exe[0x3c:])
	opt := pe + 24 // the optional header, which is not optional
	count, table := uint32(le.Uint16(exe[pe+6:])), opt+uint32(le.Uint16(exe[pe+20:]))
	at := table + 40*count
	if le.Uint16(exe[opt:]) != 0x20b || at+40 > le.Uint32(exe[opt+60:]) || !bytes.Equal(exe[at:at+40], make([]byte, 40)) || le.Uint64(exe[opt+128:]) != 0 {
		return nil, errors.New("no room for resources in this program")
	}
	sections, files := le.Uint32(exe[opt+32:]), le.Uint32(exe[opt+36:])
	va := uint32(0)
	for i := range count {
		s := exe[table+40*i:]
		va = max(va, align(le.Uint32(s[12:])+le.Uint32(s[8:]), sections))
	}

	// Three layers of lists: kinds, numbers, languages. Then where everything is, and
	// then the data.
	var kinds []uint32
	per := map[uint32]uint32{}
	for _, r := range res {
		if per[r.kind]++; per[r.kind] == 1 {
			kinds = append(kinds, r.kind)
		}
	}
	const list, item, dir = 16, 8, 0x8000_0000
	head := func(n uint32) []any { return []any{uint32(0), uint32(0), uint32(0), uint16(0), uint16(n)} }
	numbers := uint32(list + item*len(kinds))
	languages := numbers + uint32(list*len(kinds)+item*len(res))
	entries := languages + uint32((list+item)*len(res))
	data := entries + uint32(16*len(res))
	root, middle, last, where, rest := append16(nil, head(uint32(len(kinds)))...), []byte{}, []byte{}, []byte{}, []byte{}
	i := uint32(0)
	for _, k := range kinds {
		root = append16(root, k, numbers+uint32(len(middle))|dir)
		middle = append16(middle, head(per[k])...)
		for range per[k] {
			r := res[i]
			middle = append16(middle, r.id, languages+uint32(len(last))|dir)
			last = append16(append16(last, head(1)...), uint32(0x409), entries+uint32(len(where)))
			where = append16(where, va+data+uint32(len(rest)), uint32(len(r.data)), uint32(0), uint32(0))
			rest = pad(append(rest, r.data...), 8)
			i++
		}
	}
	sec := bytes.Join([][]byte{root, middle, last, where, rest}, nil)

	out := pad(append([]byte{}, exe...), files)
	copy(out[at:], append16(append([]byte(".rsrc"), 0, 0, 0), uint32(len(sec)), va, align(uint32(len(sec)), files), uint32(len(out)), uint32(0), uint32(0), uint32(0), uint32(0x4000_0040)))
	le.PutUint16(out[pe+6:], uint16(count+1))
	le.PutUint32(out[opt+56:], align(va+uint32(len(sec)), sections))
	le.PutUint32(out[opt+128:], va)
	le.PutUint32(out[opt+132:], uint32(len(sec)))
	return pad(append(out, sec...), files), nil
}

// setup makes the installer: a small program with a zip file behind it. The same program
// without that file is Dwaalspoor.exe, which opens the GUI.
func setup(arch, version string, files []file) ([]byte, error) {
	exe, err := compile("windows", arch, "./cmd/dwaalspoor-setup", "-H windowsgui -X main.version="+version)
	if err != nil {
		return nil, err
	}
	manifest, err := os.ReadFile("cmd/dwaalspoor-setup/app.manifest")
	if err != nil {
		return nil, err
	}
	if exe, err = branded(exe, version, "Dwaalspoor VPN", "Dwaalspoor.exe", manifest); err != nil {
		return nil, err
	}
	return append(append([]byte{}, exe...), zipped("dwaalspoor-vpn", append([]file{{"Dwaalspoor.exe", exe, 0o755}}, files...))...), nil
}

// nupkg puts the installers in a NuGet package. Chocolatey runs the scripts in it.
func nupkg(version string, setups []file) ([]byte, error) {
	files, err := tree("packaging/nuget")
	if err != nil {
		return nil, err
	}
	lic, err := os.ReadFile("LICENSE")
	if err != nil {
		return nil, err
	}
	for i := range files {
		if files[i].name = path.Base(files[i].name); path.Ext(files[i].name) == ".nuspec" {
			files[i].data = bytes.Replace(files[i].data, []byte("@VERSION@"), []byte(version), 1)
		} else {
			files[i].name = "tools/" + files[i].name
		}
	}
	for _, s := range setups {
		files = append(files, file{"tools/" + s.name, s.data, 0o644}, file{"tools/" + s.name + ".ignore", nil, 0o644}) // no command for the installer
	}
	files = append(files, file{"tools/LICENSE.txt", lic, 0o644},
		file{"_rels/.rels", []byte(`<?xml version="1.0" encoding="utf-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Type="http://schemas.microsoft.com/packaging/2010/07/manifest" Target="/dwaalspoor-vpn.nuspec" Id="R1"/></Relationships>
`), 0o644})
	types := `<?xml version="1.0" encoding="utf-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>`
	for _, x := range []string{"nuspec", "ps1", "exe", "ignore", "txt"} {
		types += `<Default Extension="` + x + `" ContentType="application/octet"/>`
	}
	return zipped("", append(files, file{"[Content_Types].xml", []byte(types + "</Types>\n"), 0o644})), nil
}
