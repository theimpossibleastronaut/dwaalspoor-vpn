# Releases

## Reproducible

The same source code gives bit for bit the same packages on every computer. That is more than tidy: you do not have to trust whoever made the release. Build it yourself and compare:

```sh
git checkout v0.5.0
go run ./tools/build -wintun -verify /path/to/SHA256SUMS
```

What is fixed to make this work:

- **The Go version.** The `toolchain` line in `go.mod` sets the exact version. If you have another, Go fetches the right one.
- **Your environment.** Personal Go settings, paths, language, time zone, file permissions and dates have no influence.
- **Line endings.** `.gitattributes` keeps Git on Windows from changing the files of the GUI.
- **Dependencies and wintun.** Both are pinned with a SHA-256 checksum.

`-wintun` is part of it: without that option the Windows packages have no driver, so those files are different.

The Windows installer is a small program with a zip file behind it: any program for zip files opens it, so you can see what is inside.

## Making a release

1. Put the new number in `VERSION` and in `packaging/arch/PKGBUILD`.
2. Commit, and tag the commit with the same number:

```sh
git tag -s v0.5.0 -m 'dwaalspoor-vpn 0.5.0'
git push origin v0.5.0
```

GitHub Actions does the rest (`.github/workflows/release.yml`):

1. run all tests, on Linux and on Windows;
2. build all packages on Linux;
3. build them again on Windows and compare;
4. only if everything is identical: sign a record of where the files come from, and publish them with `SHA256SUMS`;
5. publish the same programs on [GitHub Packages](https://github.com/orgs/theimpossibleastronaut/packages?repo_name=dwaalspoor-vpn): a [container image](containers.md) for amd64 and arm64, and a NuGet package with the Windows installers.

Did you already make the release on GitHub, together with the tag? Then its text stays, and the workflow adds the files. Files with the same name are replaced.

Want a dry run first? Start the *release* workflow by hand. It then does everything except publishing.

**Pitfalls**

- If the tag does not match `VERSION`, the workflow stops.
- Only the last two steps may write, and they run no code from the project. Keep it that way.
- **GitHub makes a new container package private.** After the first release, open the package, *Package settings*, *Change visibility*, and choose public. This is needed only once.
- GitHub asks for an account to download from its NuGet server, also for public packages. So the same package is on the page of the release.
- The actions are pinned to a commit. Dependabot proposes updates; read them before you merge.
- **Forgejo** reads `.github/workflows` too, but needs its own runners: one with Windows for the comparison. The publishing steps use `gh` and GitHub Packages, and work only on GitHub.

## Checking a download

```sh
sha256sum --check --ignore-missing SHA256SUMS
```

In PowerShell: `Get-FileHash .\dwaalspoor-vpn-setup.exe`.

A checksum proves that your download is intact, not who made it: whoever can replace the release can also replace `SHA256SUMS`. For that there is a signed record of which workflow and which commit made the file, from the first release after 0.4.1:

```sh
gh attestation verify dwaalspoor-vpn-setup.exe --repo theimpossibleastronaut/dwaalspoor-vpn
```

This stops somebody who only replaces files. Whoever can also change the source code and start the workflow gets such a record too. Rebuilding it yourself proves that the file belongs to the source code that you read.
