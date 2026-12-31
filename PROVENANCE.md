# Verify release provenance

This repository publishes the portfolio's public SSH signing key in
[SIGNING-PUBLIC-KEY.pub](SIGNING-PUBLIC-KEY.pub). The expected ED25519 fingerprint is:

```text
SHA256:AgU5bZlJSjUu0KsWMmVEEr+BfXpcMVNroTA33bHcQdU
```

Confirm that fingerprint through an independently trusted maintainer channel or
a previously trusted checkout before accepting a new download. A key and a
fingerprint obtained together from the same untrusted release are not independent
identity proof. The key is public; never share or request the private signing key.

## Preview.4 signing key

Preview.4 uses the maintainer's registered GitHub SSH signing key with
fingerprint `SHA256:bfGqkoLmdzHUZUsipITz8XS/0jb7dx0Yn8NgVAQk8SI` for Git
objects and the checksum signature. Use the public key asset from the
[preview.4 release](https://github.com/pouriajamali/data-admission-gate/releases/tag/v0.1.0-preview.4).
Check the fingerprint through a trusted maintainer channel. In the commands
below, substitute the preview.4 tag and fingerprint and choose a listed asset.
The repository-root public key and the original examples identify preview.3.

## What is signed

The example below verifies **v0.1.0-preview.3**. Its
`SHA256SUMS.txt.sig` is an SSH signature over the exact `SHA256SUMS.txt` bytes in
the `file` namespace. Verify that signature first, then the chosen archive's hash.
A matching unsigned hash alone is not authenticated provenance.

Use the [release page](https://github.com/pouriajamali/data-admission-gate/releases/tag/v0.1.0-preview.3)
and its exact tag/commit when selecting assets. An annotated signed tag and
exact-source package manifests accompany public previews. Missing assets or a
missing checksum signature are an incomplete publication; do not skip verification.

New release policy: sign commits and annotated release tags with the known key,
sign checksums of the actual distributed assets, and retain the public key,
independent fingerprint, verification instructions, license and attribution.
Documentation-only commits do not require a new release. Existing tags, assets
and signatures are not replaced just to add this guide. An older archive may not
contain this new guide/key file; the independently pinned public key here can
verify its existing checksum signature.

SSH provenance and GitHub's Verified status do not mean Windows Authenticode or
another OS binary signature. Application binaries remain unsigned. A valid
signature establishes integrity under the trusted key; it does not prove runtime
safety, production suitability or exclusive ownership, and does not prevent copying.
The original source uses the MIT license in LICENSE; distribution permission is
governed by that license, not inferred from signing. Preserve original copyright
and upstream attribution.
Existing licenses in other portfolio repositories are not changed by this tool.

## POSIX shell

Use a fresh directory, OpenSSH with `ssh-keygen -Y`, curl, awk and GNU
`sha256sum`. This example checks the small source archive; use the exact filename
from the signed checksum file to verify a different OS archive.

```sh
repo='pouriajamali/data-admission-gate'
tag='v0.1.0-preview.3'
archive='data-admission-gate-v0.1.0-preview.3-source.zip'
for name in "$archive" SHA256SUMS.txt SHA256SUMS.txt.sig; do
  curl --fail --location --output "$name" "https://github.com/$repo/releases/download/$tag/$name" || exit 1
done
curl --fail --location --output SIGNING-PUBLIC-KEY.pub "https://github.com/$repo/releases/download/$tag/SIGNING-PUBLIC-KEY.pub" || exit 1
```

```sh
expected='SHA256:AgU5bZlJSjUu0KsWMmVEEr+BfXpcMVNroTA33bHcQdU'
actual=$(ssh-keygen -lf SIGNING-PUBLIC-KEY.pub | awk '{print $2}')
test "$actual" = "$expected" || { echo 'Signing-key fingerprint mismatch' >&2; exit 1; }
printf 'pouriajamali %s\n' "$(cat SIGNING-PUBLIC-KEY.pub)" > allowed-signers
ssh-keygen -Y verify -f allowed-signers -I pouriajamali -n file -s SHA256SUMS.txt.sig < SHA256SUMS.txt || exit 1
entries=$(awk -v name="$archive" '$2 == name { count++ } END { print count + 0 }' SHA256SUMS.txt)
test "$entries" -eq 1 || { echo 'Chosen archive missing or duplicated in signed checksums' >&2; exit 1; }
test -f "$archive" || exit 1
sha256sum --check --strict --ignore-missing SHA256SUMS.txt || exit 1
```

The signature command should report a good `file` signature. The selected
archive must report `OK`. Other archives absent from this fresh directory are
ignored; every archive that is present must match. Stop on any failure.

## PowerShell 7 on Windows

Use a fresh directory and an existing OpenSSH `ssh-keygen` supporting `-Y`.
These commands do not install tools or change security settings.

```powershell
$ErrorActionPreference = 'Stop'
$repo = 'pouriajamali/data-admission-gate'
$tag = 'v0.1.0-preview.3'
$archive = 'data-admission-gate-v0.1.0-preview.3-source.zip'
foreach ($name in @($archive, 'SHA256SUMS.txt', 'SHA256SUMS.txt.sig')) {
    Invoke-WebRequest -Uri "https://github.com/$repo/releases/download/$tag/$name" -OutFile $name
}
Invoke-WebRequest -Uri "https://github.com/$repo/releases/download/$tag/SIGNING-PUBLIC-KEY.pub" -OutFile SIGNING-PUBLIC-KEY.pub
```

```powershell
$expectedFingerprint = 'SHA256:AgU5bZlJSjUu0KsWMmVEEr+BfXpcMVNroTA33bHcQdU'
$keyInfo = @(& ssh-keygen -lf ./SIGNING-PUBLIC-KEY.pub)
if ($LASTEXITCODE -ne 0 -or $keyInfo.Count -ne 1) { throw 'Signing-key fingerprint mismatch' }
$fields = $keyInfo[0].Trim() -split '\s+'
if ($fields.Count -lt 2 -or $fields[1] -cne $expectedFingerprint) { throw 'Signing-key fingerprint mismatch' }
$key = (Get-Content -LiteralPath ./SIGNING-PUBLIC-KEY.pub -Raw).Trim()
[IO.File]::WriteAllText((Join-Path $PWD 'allowed-signers'), "pouriajamali $key`n", [Text.UTF8Encoding]::new($false))

# Feed exact file bytes to OpenSSH; a text pipeline can change newline/encoding.
$start = [Diagnostics.ProcessStartInfo]::new('ssh-keygen')
$start.UseShellExecute = $false
$start.CreateNoWindow = $true
$start.RedirectStandardInput = $true
foreach ($arg in @('-Y','verify','-f','allowed-signers','-I','pouriajamali','-n','file','-s','SHA256SUMS.txt.sig')) { $start.ArgumentList.Add($arg) }
$check = [Diagnostics.Process]::Start($start)
$bytes = [IO.File]::ReadAllBytes((Join-Path $PWD 'SHA256SUMS.txt'))
$check.StandardInput.BaseStream.Write($bytes, 0, $bytes.Length)
$check.StandardInput.Close()
$check.WaitForExit()
$exitCode = $check.ExitCode
$check.Dispose()
if ($exitCode -ne 0) { throw 'Checksum signature verification failed' }

$pattern = '^([0-9a-f]{64}) [ *]' + [regex]::Escape($archive) + '$'
$entry = @(Get-Content -LiteralPath ./SHA256SUMS.txt | Where-Object { $_ -match $pattern })
if ($entry.Count -ne 1) { throw 'Chosen archive missing or duplicated in signed checksums' }
$actualHash = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant()
if ($actualHash -ne $entry[0].Substring(0,64)) { throw 'Archive checksum mismatch' }
Write-Output "Verified signature and SHA256: $archive"
```

Do not normalize/edit the downloaded checksum file before verification. A valid
signature over different bytes or a matching hash for another filename does not
verify the chosen archive. Preserve failures and obtain a trusted copy rather
than skipping a failed signature or fingerprint check.

The v0.1.0-preview.1 runtime/source archives remain bound to commit79b55551092ba427c457c8e87eb094b31ebe81be and contain the historical raw-key URL. This current online guide uses the immutable release key asset; no archive/tag/checksum/signature bytes were replaced.


## Locally admitted actionlint tooling

The maintainer actionlint1.7.12 source is commit
914e7df21a07ef503a81201c76d2b11c789d3fca, tree
ecee8c9c752f012b2da57a5fc59863624539b43b. All850 original members retain
Git blob/mode and SHA256/size pins. Original go.mod/go.sum remain immutable;
the separate exact20-module overlay selects x/sys0.44.0. Actual admitted
Go1.26.11 and govulncheck1.9.0 inputs are reused from the single producer.
Module authentication used canonical SumDB signatures/checkpoints and full
container/member/h1 verification; no version-only or raw-HTTPS admission.

Four supervised fresh builds produced byte-identical target pairs. Actual
source/package/init and binary evidence binds36 metadata dispositions to the
same frozen official advisory snapshot. The Windows SDK DNS member is tied to
its exact fixed upstream blob; module absence alone does not clear that import.
All90 original tooling notice texts are retained in the separate sealed bundles.
The full50-vector suite passed in optimization modes0/1/2 with zero candidate
executions. Actual native version/valid/invalid/default/direct controls then
passed on Windows and Linux, with real aggregate caps and owned teardown.

The checker trusts independently reviewed source-held byte/proof identities,
never candidate PASS/self-hashes. Linux executes a sealed memfd copy; Windows
holds executable/ancestor identity through suspended-child Job assignment.
The default/direct entries have no vendor/cache/latest/download fallback.
The old upstream executable was never executed. These project entry guards do
not claim OS prevention of manual executable invocation or future security.

The [tooling release](https://github.com/pouriajamali/data-admission-gate/releases/tag/tooling-actionlint-v1.7.12-go1.26.11-r1)
has five actual public downloads with size/hash/known-key signature verification.
[Producer CI43275123686](https://github.com/pouriajamali/data-admission-gate/actions/runs/43275123686)
observed Windows import/default-lint Job4GiB/CPU2/64, membership before resume
and zero descendants. It was tooling-only; app/consumer exact-commit CI is separate.
The tooling graph/output stays separate from application runtime SBOMs and
the six application release assets. Public delivery requires its own exact
candidate gate. See [docs/ACTIONLINT-BUILD.md](docs/ACTIONLINT-BUILD.md).

## Sealed tooling release provenance

The shared input tag is tooling-actionlint-v1.7.12-go1.26.11-r1 in
pouriajamali/data-admission-gate. Its two ZIP hashes/sizes are pinned in the
reviewed source lock. Verify the file-namespace signed SHA256SUMS against the
independently trusted ED25519 fingerprint printed above and principal
pouriajamali. Candidate PASS/self-hashes and a co-downloaded key alone are not
trust anchors. The archive carries all original tooling notices plus the
Go Vulnerability Database CC-BY-4.0 license/attribution. Producer path strings
are observations; fresh runtime reads only reviewed source and archive-relative
inputs. See docs/ACTIONLINT-BUILD.md for controlled import/default/direct routes.

## Preview.3 publication provenance

Aggregate exact already-tested native bytes in a private draft. Sign and verify
checksums with the established independent fingerprint/principal/file namespace
before public publication. The local delivery receipt records observed per-OS
results, exact healthy-case reuse, host skips and the no-Actions boundary.

Never overwrite an earlier tag, archive, checksum, signature or key. Reopen the
actual public tag, source, assets and landing page after publication. A source
push or local build alone does not prove downloadable delivery. Application
binaries are not Authenticode-signed; checksum signing remains a separate claim.
