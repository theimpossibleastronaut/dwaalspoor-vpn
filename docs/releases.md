# Releases

## Reproducible

The same source code gives bit for bit the same packages on every computer. That is more than tidy: you do not have to trust whoever made the release. Build it yourself and compare:

```sh
git checkout v0.5.1
go run ./tools/build -wintun -verify /path/to/SHA256SUMS
```

What is fixed to make this work:

- **The Go version.** The `toolchain` line in `go.mod` sets the exact version. If you have another, Go fetches the right one.
- **Your environment.** Personal Go settings, paths, language, time zone, file permissions and dates have no influence.
- **Line endings.** `.gitattributes` keeps Git on Windows from changing the files of the GUI.
- **Dependencies and wintun.** Both are pinned with a SHA-256 checksum.

`-wintun` is part of it: without that option the Windows packages have no driver, so those files are different.

The Windows installer is a small program with a zip file behind it: any program for zip files opens it, so you can see what is inside. For the macOS one, `pkgutil --expand dwaalspoor-vpn.pkg inside` does that.

## Making a release

Make a release on GitHub, with a new tag like `v1.2.3` on the last commit of `main`. Or push only the tag. GitHub Actions does the rest (`.github/workflows/release.yml`):

1. put the new number in the source, when it is not there yet: `VERSION`, this page, the README and the package for Arch. That is a new commit on `main`. The tag moves to it, and the workflow starts again there;
2. run the tests on Linux and Windows;
3. build all packages on Linux, also those for macOS;
4. build them again on Windows and compare;
5. only if everything is identical: sign a record of where the files come from, and publish them with `SHA256SUMS`;
6. publish the same programs on [GitHub Packages](https://github.com/orgs/theimpossibleastronaut/packages?repo_name=dwaalspoor-vpn): a [container image](containers.md) for amd64 and arm64, and a NuGet package with the Windows installers.

Did you already make the release on GitHub, together with the tag? Then its text stays, and the workflow adds the files. Files with the same name are replaced.

Want a dry run first? Start the *release* workflow by hand. It then does everything except publishing.

**Pitfalls**

- **Afterwards, get the new commit**: `git pull --tags --force`. Your own copy of the tag is still on the commit before it.
- The workflow changes the number only for a higher version, and only when the tag is on the last commit of `main`. Otherwise it stops, and says why.
- **Signed tags** (`git tag -s`) are never moved, because that would remove the signature. Put the number in the source yourself first.
- Is `main` protected? Then allow GitHub Actions to push there, or change the number yourself.
- Only the first step and the last two may write, and they run no code from the project. Keep it that way.
- **GitHub makes a new container package private.** After the first release, open the package, *Package settings*, *Change visibility*, and choose public. This is needed only once.
- GitHub asks for an account to download from its NuGet server, also for public packages. So the same package is on the page of the release.
- **A release is not tested on macOS.** GitHub often has no Mac free, so nothing waits for one. Did you change something for macOS? Then start the *macos* workflow by hand before the release. "The job was not acquired by Runner" means that there was no Mac: try again later.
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
