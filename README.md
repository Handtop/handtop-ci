# Handtop candidate checks

**Experimental test packages only. Do not install on devices.**

Use the [official Handtop releases](https://github.com/Handtop/handtop/releases) for images and the Update app for supported upgrades. CI assets here are test inputs. They can change between builds and are unsuitable as APT sources.

The candidate workflow uses the build's model profiles and test plan to select jobs on disposable ARM64 machines. Virtual captures each planned model in its supported themes. Update exercises the package manager and recovery using a verified copy of the candidate filesystem. The reference partition and kernel come from the image identified in the build record.

The [jump test](https://github.com/Handtop/handtop/blob/main/tools/jump-test.sh) starts with the released bridge image, updates to the candidate, rolls back and installs the candidate again. When the plan requires [migration checks](https://github.com/Handtop/handtop/blob/main/tools/migrate-test.sh), each starts with a stock RG35XX H image and tests migration through the signed bridge before installing the candidate. Hardware checks still take place on a handheld.

## Inputs and evidence

Each CI prerelease has a unique build ID. Its manifest identifies the source commit, archive commit, candidate version and SHA-256 digests of the package archive and every file inside it. A development trial covers one declared image. Trials and earlier migration pilots cannot qualify a product release.

Update, Jump and migration jobs check the saved plan against `tools/ci-expectations.json` at the Handtop source commit before running. The runner and collector each verify the count and SHA-256 digest of the ordered, version-normalized passing assertions. Review changes to these expectations alongside the tests in Handtop.

The candidate workflow runs by explicit dispatch with a build ID and the SHA-256 digest of the saved plan. Pull requests do not trigger it. Each job checks the inputs it uses. The results include coverage, timing and resource use. Failure reports give the last stage and progress when available. Virtual encrypts verified screenshots for the build operator before upload. Raw logs and private keys stay off the public site.

For a single-image development trial, `virtual_only` runs the Virtual diagnostic separately. Its optional `virtual_runner` input accepts a reviewed Handtop commit that changes only the executable `tools/virtual-test.sh`. The model dimensions and full capture list must match the original plan. Reports record the test revision separately from the image source. Partial diagnostics never produce a candidate verdict.

See [Actions](https://github.com/Handtop/handtop-ci/actions) for run results.
<!-- handtop-ci:begin -->
<!-- build 2026-12-23T15:39:30Z 51372254976 1 -->
## Latest candidate · PASS

Handtop 0.6.5 · `ci-a2e4328009704aaf9a51c299b1680c4a` · 2026-12-23T15:39:30Z

8/8 jobs passed across 4 model profiles · [Full results](https://github.com/Handtop/handtop-ci/actions/runs/51372254976/attempts/1) · [Hardware support](https://github.com/Handtop/handtop/blob/main/ports/README.md#models)
<!-- handtop-ci:end -->
