# Handtop migration and update checks

**Experimental test packages only. Do not install on devices.**

Use the [official Handtop releases](https://github.com/Handtop/handtop/releases) for images and the Update app for supported upgrades. CI assets here are test inputs. They can change between builds and are unsuitable as APT sources.

The workflow starts three disposable ARM64 machines. Two start with stock RG35XX H images, v0.4.0 and v0.4.1. Each runs the [Handtop migration test](https://github.com/Handtop/handtop/blob/main/tools/migrate-test.sh) against the signed v0.6.3 bridge, then updates the same installation to the candidate. The checks include recovery from interruption and preservation of user files.

The third machine runs the [jump test](https://github.com/Handtop/handtop/blob/main/tools/jump-test.sh). It starts with the released v0.6.3 RG35XX H DDR4 image, updates directly to the candidate, rolls back, and installs the candidate again. All three jobs run in a chroot. Hardware checks still take place on a handheld.

## Inputs and evidence

Each CI prerelease has a unique build ID. Its `manifest.json` identifies the source commit, archive commit, candidate version and SHA-256 digests for `r1.tar` and every file inside it. A pilot can use a development build with a separately rebuilt module. Pilot results never qualify a product release.

The maintainer dispatches the workflow from `main` with the build ID and the manifest digest recorded when packaging the build. Pull requests do not trigger the workflow. Each job verifies its starting image, the signed archive and the candidate before running. Each successful report includes the ordered checks, input identifiers, timing and resource use. Failure reports give the last stage and progress when available. Raw device logs and private build inputs stay out of this repository.

See [Actions](https://github.com/Handtop/handtop-ci/actions) for run results.
