package main

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"os"
	"path"
	"strings"
)

// pkg writes an installer for macOS: a xar archive with a description for the
// installer of Apple, and a script with everything that it needs next to it. The
// script does the work, so there is no list of files for Apple (a "Payload" and "Bom").
// bins has the program for every kind of Mac, with the name that "uname -m" gives.
func pkg(version string, bins, app []file, script []byte) ([]byte, error) {
	read := func(name string) ([]byte, error) {
		b, err := os.ReadFile("packaging/macos/" + name)
		return bytes.ReplaceAll(b, []byte("@VERSION@"), []byte(version)), err
	}
	dist, err := read("Distribution")
	if err != nil {
		return nil, err
	}
	info, err := read("PackageInfo")
	if err != nil {
		return nil, err
	}
	post, err := read("postinstall")
	if err != nil {
		return nil, err
	}
	scripts := append([]file{{"postinstall", post, 0o755}, {"install.sh", script, 0o755}}, append(app, bins...)...)
	return xar([]file{{"Distribution", dist, 0}, {"dwaalspoor-vpn.pkg/PackageInfo", info, 0}, {"dwaalspoor-vpn.pkg/Scripts", cpio(scripts), 0}}), nil
}

// macApp is what install.sh makes /Applications/Dwaalspoor.app of, next to the program.
func macApp(version string) ([]file, error) {
	l, err := tree("packaging/macos/Info.plist", "packaging/macos/dwaalspoor.icns")
	for i := range l {
		l[i].name = strings.TrimPrefix(l[i].name, "packaging/")
	}
	if err == nil {
		l[0].data = bytes.ReplaceAll(l[0].data, []byte("@VERSION@"), []byte(version))
	}
	return l, err
}

// cpio writes the oldest portable kind (odc), compressed: the one that Apple uses.
func cpio(files []file) []byte {
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	n := 0
	put := func(name string, mode int64, data []byte) {
		n++
		fmt.Fprintf(z, "070707%06o%06o%06o%06o%06o%06o%06o%011o%06o%011o%s\x00", 0, n, mode, 0, 0, 1, 0, stamp.Unix(), len(name)+1, len(data), name)
		z.Write(data)
	}
	put(".", 0o040755, nil)
	seen := map[string]bool{".": true}
	for _, f := range files {
		if d := path.Dir(f.name); !seen[d] { // never deeper than one
			seen[d] = true
			put("./"+d, 0o040755, nil)
		}
		put("./"+f.name, 0o100000|f.mode, f.data)
	}
	n = -1
	put("TRAILER!!!", 0, nil)
	z.Close()
	return b.Bytes()
}

// xar writes an archive of the kind that macOS uses for packages: a header, a list of
// contents in XML, and the files. The SHA-1 is part of the format, against damage only.
func xar(files []file) []byte {
	var toc, heap bytes.Buffer
	id, dir := 0, ""
	at := sha1.Size // the first thing after the list is the checksum of the list
	fmt.Fprintf(&toc, `<?xml version="1.0" encoding="UTF-8"?><xar><toc><creation-time>%s</creation-time><checksum style="sha1"><offset>0</offset><size>%d</size></checksum>`, stamp.Format("2006-01-02T15:04:05"), sha1.Size)
	for _, f := range files {
		d, name := path.Split(f.name)
		if d != dir { // files of one directory come together, and never deeper than one
			id++
			fmt.Fprintf(&toc, `<file id="%d"><name>%s</name><type>directory</type><mode>0755</mode>`, id, strings.TrimSuffix(d, "/"))
			dir = d
		}
		id++
		sum := fmt.Sprintf("%x", sha1.Sum(f.data))
		fmt.Fprintf(&toc, `<file id="%d"><name>%s</name><type>file</type><mode>0644</mode><data><offset>%d</offset><size>%d</size><length>%[4]d</length><encoding style="application/octet-stream"/><archived-checksum style="sha1">%[5]s</archived-checksum><extracted-checksum style="sha1">%[5]s</extracted-checksum></data></file>`, id, name, at, len(f.data), sum)
		heap.Write(f.data)
		at += len(f.data)
	}
	if dir != "" {
		toc.WriteString("</file>")
	}
	toc.WriteString("</toc></xar>")
	var small, out bytes.Buffer
	z := zlib.NewWriter(&small)
	z.Write(toc.Bytes())
	z.Close()
	out.WriteString("xar!")
	for _, v := range []any{uint16(28), uint16(1), uint64(small.Len()), uint64(toc.Len()), uint32(1)} { // sizes, version 1, SHA-1
		binary.Write(&out, binary.BigEndian, v)
	}
	sum := sha1.Sum(small.Bytes())
	out.Write(small.Bytes())
	out.Write(sum[:])
	out.Write(heap.Bytes())
	return out.Bytes()
}
