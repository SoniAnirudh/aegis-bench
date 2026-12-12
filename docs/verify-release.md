# Verify a release

Every release publishes four archives, `checksums.txt`, and its Sigstore bundle `checksums.txt.sigstore.json`. The release workflow signs `checksums.txt` keylessly and also records a GitHub build-provenance attestation for each archive. You need [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) and the [GitHub CLI](https://cli.github.com/).

Download the archive for your platform, `checksums.txt` and `checksums.txt.sigstore.json` from the release page into one directory, then run the steps below from it. Replace `<tag>` with the release tag, for example `v0.1.0`.

## 1. Check the archive against the checksums

```sh
sha256sum --ignore-missing -c checksums.txt
```

On macOS without `sha256sum`, use `shasum -a 256 --ignore-missing -c checksums.txt`.

## 2. Check the signature on the checksums

```sh
cosign verify-blob \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity "https://github.com/SoniAnirudh/aegis-bench/.github/workflows/release.yaml@refs/tags/<tag>" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  checksums.txt
```

`Verified OK` means the file was signed by this repository's release workflow for that tag.

## 3. Check the build provenance

```sh
gh attestation verify <archive> --repo SoniAnirudh/aegis-bench
```

This confirms the archive was built by the release workflow from this repository.

## 4. Check the version

```sh
tar -xzf <archive>
./aegis-bench version
```

It prints `aegis-bench <version>`, the tag without its leading `v`.
