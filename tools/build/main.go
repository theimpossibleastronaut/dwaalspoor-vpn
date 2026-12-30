// Command build makes release packages for every platform, on every platform:
//
//	go run ./tools/build                    all targets
//	go run ./tools/build linux/amd64        one target
//	go run ./tools/build -wintun            also fetch the Windows driver library
//	go run ./tools/build -verify SHA256SUMS build, and compare with a release
//
// No cgo, so no cross compilers are needed. Output goes to dist/.
//
// Builds are reproducible: the same source gives the same files, bit for bit,
// on any computer. That needs one exact Go version (the toolchain line in
// go.mod, fetched when it is missing), and no influence from paths, dates, file
// rights, language or personal Go settings.
package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"
)

var targets = []string{"linux/amd64", "linux/arm64", "linux/arm", "windows/amd64", "windows/arm64", "freebsd/amd64", "freebsd/arm64", "openbsd/amd64", "openbsd/arm64", "darwin/amd64", "darwin/arm64"}

// The official release of https://www.wintun.net with its published checksum.
const (
	wintunURL = "https://www.wintun.net/builds/wintun-0.14.1.zip"
	wintunSum = "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51"
	wintunDir = "third_party/wintun"
)

type file struct {
	name string
	data []byte
	mode int64
}

func main() {
	wt := flag.Bool("wintun", false, "download wintun.dll (checked with SHA-256) and add it to the Windows packages")
	verify := flag.String("verify", "", "compare the result with this SHA256SUMS file")
	flag.Parse()
	err := sameGo()
	if err == nil {
		err = run(*wt, *verify, flag.Args())
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "build:", err)
		os.Exit(1)
	}
}

// sameGo starts this program again when it runs with another Go version than
// go.mod names. Not only the compiler matters: compress/gzip does too.
func sameGo() error {
	mod, err := os.ReadFile("go.mod")
	if err != nil {
		return errors.New("run this from the root of the project: go run ./tools/build")
	}
	want := regexp.MustCompile(`(?m)^toolchain (go[0-9.]+)\s*$`).FindSubmatch(mod)
	if want == nil {
		return errors.New("go.mod has no toolchain line")
	}
	if runtime.Version() == string(want[1]) {
		return nil
	}
	if os.Getenv("DWAALSPOOR_BUILD") != "" {
		return fmt.Errorf("could not switch from %s to %s", runtime.Version(), want[1])
	}
	fmt.Printf("this is %s, switching to %s\n", runtime.Version(), want[1])
	c := exec.Command("go", append([]string{"run", "./tools/build"}, os.Args[1:]...)...)
	c.Env = append(os.Environ(), "GOTOOLCHAIN="+string(want[1]), "DWAALSPOOR_BUILD=1")
	c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := c.Run(); err != nil {
		os.Exit(1) // it has told why
	}
	os.Exit(0)
	return nil
}

// goEnv is the environment for the compiler: ours, without anything that can
// change the result. Only where to fetch and store modules is kept.
func goEnv(extra ...string) ([]string, error) {
	var env []string
	for _, kv := range os.Environ() {
		if k := strings.ToUpper(kv); !strings.HasPrefix(k, "GO") && !strings.HasPrefix(k, "CGO_") && !strings.HasPrefix(k, "DWAALSPOOR_") {
			env = append(env, kv)
		}
	}
	keep := []string{"GOPROXY", "GOSUMDB", "GONOSUMDB", "GONOPROXY", "GOPRIVATE", "GOMODCACHE", "GOCACHE", "GOPATH", "GOROOT"}
	out, err := exec.Command("go", append([]string{"env"}, keep...)...).Output()
	if err != nil {
		return nil, fmt.Errorf("go env: %w", err)
	}
	for i, v := range strings.Split(strings.ReplaceAll(string(out), "\r", ""), "\n") {
		if i < len(keep) && v != "" {
			env = append(env, keep[i]+"="+v)
		}
	}
	return append(append(env, "GOENV=off", "GOTOOLCHAIN=local", "GOWORK=off", "GOAMD64=v1", "GOARM64=v8.0", "GOARM=6", "GOFIPS140=off", "CGO_ENABLED=0", "DWAALSPOOR_LANG=en"), extra...), nil
}

func run(wt bool, verify string, want []string) error {
	v, err := os.ReadFile("VERSION")
	if err != nil {
		return err
	}
	var theirs []byte
	if verify != "" { // read it first: the build writes a file with the same name
		if theirs, err = os.ReadFile(verify); err != nil {
			return err
		}
	}
	version := strings.TrimSpace(string(v))
	if wt {
		if err := fetchWintun(); err != nil {
			return err
		}
	}
	if len(want) == 0 {
		want = targets
	}
	if err := os.MkdirAll("dist", 0o755); err != nil {
		return err
	}
	comp := map[string][]byte{}
	for _, sh := range []string{"bash", "zsh", "fish", "powershell"} {
		c := exec.Command("go", "run", "./cmd/dwaalspoor-vpn", "completion", sh)
		if c.Env, err = goEnv(); err != nil {
			return err
		}
		out, err := c.Output()
		if err != nil {
			return fmt.Errorf("completion %s: %w", sh, err)
		}
		comp[sh] = out
	}
	docs, err := tree("README.md", "LICENSE", "THIRD_PARTY.md", "docs")
	if err != nil {
		return err
	}
	boot, err := tree("packaging/bootstrap")
	if err != nil {
		return err
	}
	for i := range boot {
		if boot[i].name = strings.TrimPrefix(boot[i].name, "packaging/"); strings.HasSuffix(boot[i].name, ".sh") {
			boot[i].mode = 0o755
		}
	}
	desk, err := tree("packaging/desktop/dwaalspoor-vpn.desktop", "packaging/desktop/dwaalspoor-vpn.svg")
	if err != nil {
		return err
	}
	script, err := os.ReadFile("packaging/install.sh")
	if err != nil {
		return err
	}
	app, err := macApp(version)
	if err != nil {
		return err
	}
	var sums []string
	add := func(name string, data []byte) error {
		s := sha256.Sum256(data)
		sums = append(sums, hex.EncodeToString(s[:])+"  "+name)
		fmt.Printf("%-52s %5.1f MB\n", name, float64(len(data))/1e6)
		return os.WriteFile(filepath.Join("dist", name), data, 0o644)
	}
	var setups, macs []file // for the NuGet package, and for the installer of macOS
	for _, t := range want {
		goos, arch, ok := strings.Cut(t, "/")
		if !ok {
			return fmt.Errorf("%q: use os/arch", t)
		}
		bin, err := compile(goos, arch, "./cmd/dwaalspoor-vpn", "-X dwaalspoor-vpn/internal/node.Version="+version)
		if err != nil {
			return err
		}
		if goos == "windows" {
			if bin, err = branded(bin, version, "Dwaalspoor VPN", "dwaalspoor-vpn.exe", nil); err != nil {
				return err
			}
		}
		if t == runtime.GOOS+"/"+runtime.GOARCH { // handy for development
			ext := ""
			if goos == "windows" {
				ext = ".exe"
			}
			if err := os.WriteFile("dist/dwaalspoor-vpn"+ext, bin, 0o755); err != nil {
				return err
			}
		}
		if arch == "arm" { // the name that Debian has for it. Raspberry Pi OS uses it for ARMv6 too, so GOARM is 6
			arch = "armhf"
		}
		base := fmt.Sprintf("dwaalspoor-vpn-%s-%s-%s", version, strings.Replace(goos, "darwin", "macos", 1), arch)
		files := append([]file{}, docs...)
		var name string
		var data, inst []byte
		if goos == "windows" {
			prog := []file{{"dwaalspoor-vpn.exe", bin, 0o755}} // what the installer brings
			files = append(files, file{"completion/dwaalspoor-vpn.ps1", comp["powershell"], 0o644})
			ps, err := os.ReadFile("scripts/get-wintun.ps1")
			if err != nil {
				return err
			}
			files = append(files, file{"get-wintun.ps1", ps, 0o644})
			if wt { // only when asked: a file left from last time must not change the package
				dll, err := os.ReadFile(filepath.Join(wintunDir, arch, "wintun.dll"))
				if err != nil {
					return err
				}
				lic, err := os.ReadFile(filepath.Join(wintunDir, "LICENSE.txt"))
				if err != nil {
					return err
				}
				prog = append(prog, file{"wintun.dll", dll, 0o644}, file{"wintun-LICENSE.txt", lic, 0o644})
			} else {
				fmt.Println("  note: without wintun.dll, use -wintun or run get-wintun.ps1 on Windows")
			}
			name, data = base+".zip", zipped(base, append(files, prog...))
			for _, d := range docs {
				if d.name == "LICENSE" || d.name == "THIRD_PARTY.md" {
					prog = append(prog, d)
				}
			}
			if inst, err = setup(arch, version, prog); err != nil {
				return err
			}
		} else {
			files = append(files, file{"dwaalspoor-vpn", bin, 0o755}, file{"completion/dwaalspoor-vpn.bash", comp["bash"], 0o644}, file{"completion/_dwaalspoor-vpn", comp["zsh"], 0o644}, file{"completion/dwaalspoor-vpn.fish", comp["fish"], 0o644})
			files = append(files, file{"install.sh", script, 0o755})
			if goos == "darwin" {
				files = append(files, app...)
				macs = append(macs, file{"dwaalspoor-vpn-" + strings.Replace(arch, "amd64", "x86_64", 1), bin, 0o755})
			} else {
				for _, d := range desk {
					files = append(files, file{strings.TrimPrefix(d.name, "packaging/"), d.data, d.mode})
				}
			}
			if goos == "linux" {
				files = append(files, boot...)
			}
			name, data = base+".tar.gz", tarred(base+"/", files)
		}
		if err := add(name, data); err != nil {
			return err
		}
		if goos == "windows" {
			setups = append(setups, file{"setup-" + arch + ".exe", inst, 0o644})
			// Without the version, so that a link to the newest one can stay the same.
			if err := add("dwaalspoor-vpn-"+strings.TrimSuffix("setup-"+arch, "-amd64")+".exe", inst); err != nil {
				return err
			}
		}
		if goos == "linux" {
			d, err := deb(version, arch, bin, comp, docs, boot, desk)
			if err != nil {
				return err
			}
			if err := add(fmt.Sprintf("dwaalspoor-vpn_%s_%s.deb", version, arch), d); err != nil {
				return err
			}
		}
	}
	if len(setups) == 2 { // the same package for amd64 and arm64
		n, err := nupkg(version, setups)
		if err != nil {
			return err
		}
		if err := add("dwaalspoor-vpn."+version+".nupkg", n); err != nil {
			return err
		}
	}
	if len(macs) == 2 { // one installer for both, also without the version in its name
		p, err := pkg(version, macs, app, script)
		if err != nil {
			return err
		}
		if err := add("dwaalspoor-vpn.pkg", p); err != nil {
			return err
		}
	}
	sort.Slice(sums, func(i, j int) bool { return sums[i][64:] < sums[j][64:] })
	if err := os.WriteFile("dist/SHA256SUMS", []byte(strings.Join(sums, "\n")+"\n"), 0o644); err != nil {
		return err
	}
	if verify == "" {
		return nil
	}
	known, bad := map[string]bool{}, 0
	for _, l := range strings.Split(string(theirs), "\n") {
		known[strings.TrimSpace(l)] = true
	}
	for _, l := range sums {
		if !known[l] {
			bad++
			fmt.Println("DIFFERENT", l[66:])
		}
	}
	if bad > 0 {
		return fmt.Errorf("%d of %d files are not the same as in %s", bad, len(sums), verify)
	}
	fmt.Printf("identical: all %d files match %s\n", len(sums), verify)
	return nil
}

func compile(goos, arch, pkg, ldflags string) ([]byte, error) {
	out := filepath.Join("dist", "tmp-"+goos+"-"+arch) // not in /tmp: there another user could swap it
	defer os.Remove(out)
	c := exec.Command("go", "build", "-trimpath", "-buildvcs=false", "-ldflags", "-s -w -buildid= "+ldflags, "-o", out, pkg)
	env, err := goEnv("GOOS="+goos, "GOARCH="+arch)
	if err != nil {
		return nil, err
	}
	c.Env = env
	c.Stderr = os.Stderr
	if err := c.Run(); err != nil {
		return nil, fmt.Errorf("%s/%s: %w", goos, arch, err)
	}
	return os.ReadFile(out)
}

func tree(roots ...string) (out []file, err error) {
	for _, r := range roots {
		err = filepath.WalkDir(r, func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			b, err := os.ReadFile(p)
			out = append(out, file{filepath.ToSlash(p), b, 0o644})
			return err
		})
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// A fixed date makes builds reproducible: same source, same checksum.
var stamp = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func tarred(prefix string, files []file) []byte {
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	t := tar.NewWriter(z)
	seen := map[string]bool{}
	for _, f := range files {
		n := prefix + f.name
		var dirs []string
		for d := path.Dir(n); d != "." && d != "/" && !seen[d]; d = path.Dir(d) {
			seen[d] = true
			dirs = append(dirs, d)
		}
		for i := len(dirs) - 1; i >= 0; i-- {
			t.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: dirs[i] + "/", Mode: 0o755, ModTime: stamp, Uname: "root", Gname: "root"})
		}
		t.WriteHeader(&tar.Header{Name: n, Mode: f.mode, Size: int64(len(f.data)), ModTime: stamp, Uname: "root", Gname: "root"})
		t.Write(f.data)
	}
	t.Close()
	z.Close()
	return b.Bytes()
}

func zipped(prefix string, files []file) []byte {
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for _, f := range files {
		h := &zip.FileHeader{Name: path.Join(prefix, f.name), Method: zip.Deflate, Modified: stamp}
		w, _ := z.CreateHeader(h)
		w.Write(f.data)
	}
	z.Close()
	return b.Bytes()
}

// deb writes a Debian package: an "ar" archive with two tarballs.
func deb(version, arch string, bin []byte, comp map[string][]byte, docs, boot, desk []file) ([]byte, error) {
	u, err := os.ReadFile("internal/cli/units/systemd.service")
	if err != nil {
		return nil, err
	}
	unit := strings.NewReplacer("@BIN@", "/usr/bin/dwaalspoor-vpn", "@DIR@", "/var/lib/dwaalspoor-vpn").Replace(string(u))
	files := []file{{"./usr/bin/dwaalspoor-vpn", bin, 0o755}, {"./usr/lib/systemd/system/dwaalspoor-vpn.service", []byte(unit), 0o644},
		{"./usr/share/bash-completion/completions/dwaalspoor-vpn", comp["bash"], 0o644}, {"./usr/share/zsh/vendor-completions/_dwaalspoor-vpn", comp["zsh"], 0o644},
		{"./usr/share/fish/vendor_completions.d/dwaalspoor-vpn.fish", comp["fish"], 0o644},
		{"./usr/share/applications/dwaalspoor-vpn.desktop", desk[0].data, 0o644}, {"./usr/share/icons/hicolor/scalable/apps/dwaalspoor-vpn.svg", desk[1].data, 0o644}}
	for _, d := range docs {
		files = append(files, file{"./usr/share/doc/dwaalspoor-vpn/" + d.name, d.data, 0o644})
	}
	for _, b := range boot {
		files = append(files, file{"./usr/share/dwaalspoor-vpn/" + b.name, b.data, b.mode})
	}
	size := 0
	for _, f := range files {
		size += len(f.data)
	}
	control := fmt.Sprintf("Package: dwaalspoor-vpn\nVersion: %s\nArchitecture: %s\nMaintainer: dwaalspoor-vpn <root@localhost>\nInstalled-Size: %d\nSection: net\nPriority: optional\nRecommends: systemd-resolved, pkexec | policykit-1\nDescription: Anonymous, self-discovering VPN\n Peer-to-peer overlay network with onion tunnels, post-quantum encryption\n and .dwaalspoor names. It starts when it is installed, and then also forwards\n encrypted traffic of others.\n", version, arch, size/1024)
	// Like other services on Debian: a new one is started, and an update leaves it as it was.
	post := `#!/bin/sh
set -e
if [ "$1" = configure ]; then
  getent group dwaalspoor >/dev/null || groupadd --system dwaalspoor
  [ -n "$2" ] || systemctl enable dwaalspoor-vpn || true
  if [ -d /run/systemd/system ]; then
    systemctl daemon-reload || true
    if [ -n "$2" ]; then systemctl try-restart dwaalspoor-vpn || true; else deb-systemd-invoke start dwaalspoor-vpn || true; fi
  fi
fi
`
	pre := "#!/bin/sh\nset -e\nif [ \"$1\" = remove ] && [ -d /run/systemd/system ]; then systemctl disable --now dwaalspoor-vpn || true; fi\n"
	ctl := tarred("./", []file{{"control", []byte(control), 0o644}, {"postinst", []byte(post), 0o755}, {"prerm", []byte(pre), 0o755}})
	var b bytes.Buffer
	b.WriteString("!<arch>\n")
	for _, m := range []file{{"debian-binary", []byte("2.0\n"), 0}, {"control.tar.gz", ctl, 0}, {"data.tar.gz", tarred("", files), 0}} {
		fmt.Fprintf(&b, "%-16s%-12d%-6d%-6d%-8s%-10d`\n", m.name, stamp.Unix(), 0, 0, "100644", len(m.data))
		b.Write(m.data)
		if len(m.data)%2 == 1 {
			b.WriteByte('\n')
		}
	}
	return b.Bytes(), nil
}

func fetchWintun() error {
	r, err := http.Get(wintunURL)
	if err != nil {
		return err
	}
	defer r.Body.Close()
	b, err := io.ReadAll(io.LimitReader(r.Body, 16<<20))
	if err != nil {
		return err
	}
	if s := sha256.Sum256(b); hex.EncodeToString(s[:]) != wintunSum {
		return fmt.Errorf("wintun: wrong checksum (HTTP %s), nothing saved", r.Status)
	}
	z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		return err
	}
	for from, to := range map[string]string{"wintun/bin/amd64/wintun.dll": "amd64/wintun.dll", "wintun/bin/arm64/wintun.dll": "arm64/wintun.dll", "wintun/LICENSE.txt": "LICENSE.txt"} {
		f, err := z.Open(from)
		if err != nil {
			return err
		}
		data, err := io.ReadAll(f)
		f.Close()
		if err != nil {
			return err
		}
		p := filepath.Join(wintunDir, filepath.FromSlash(to))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(p, data, 0o644); err != nil {
			return err
		}
	}
	fmt.Println("wintun 0.14.1: checksum ok")
	return nil
}
