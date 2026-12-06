# Contributing

Thank you for looking at this. The most useful contribution is a review of
the cryptographic code by someone who knows the field, and a report of
anything that looks wrong is welcome even without a fix.

## Security problems

Do not open a public issue. Follow [SECURITY.md](SECURITY.md).

## Scope

The package implements CNSA 2.0 and nothing else. A pull request that adds
another algorithm, another parameter set or a runtime dependency will be
declined, however well it is written. The README lists what is left out and
why.

## Before opening a pull request

```sh
dart pub get
dart format lib bin example benchmark/benchmark.dart test tool/*.dart
dart analyze --fatal-infos
dart test
dart test -p chrome
dart test -p chrome -c dart2wasm
dart run cnsa:audit lib bin example benchmark tool pubspec.yaml
dart run tool/api_snapshot.dart --check
```

CI checks formatting with Dart 3.14.2, because the formatter's output
changes between SDK releases and pub.dev scores the package with the latest
stable one. An older SDK lays out a few test files differently. Run
`dart pub get` before formatting: the formatter reads the language version
of the package from the resolved configuration.

A change to `lib/` also needs:

- Tests. CI fails when line coverage of `lib/` drops below 99%. A change to
  a decoder also gets a case in `test/fuzz/decoder_fuzz_test.dart`.
- A citation. Functions name the section or algorithm of the standard they
  implement.
- Arithmetic that is correct on the web, where integers are doubles: no
  intermediate value above 53 bits and no reliance on 64-bit wraparound.
- No branch, array index, division or early exit that depends on a secret.
  If the change touches code that handles secrets, run the timing check on
  a quiet machine and include its output:

  ```sh
  dart compile exe tool/timing_check.dart -o /tmp/timing_check
  /tmp/timing_check
  ```

- When the public API changes, an updated snapshot:
  `dart run tool/api_snapshot.dart --write`. Review the difference in
  `doc/public_api.txt`. A removed or changed line is a breaking change and
  needs a reason.
- An entry in [CHANGELOG.md](CHANGELOG.md), and a line in the
  [risk register](doc/SECURITY_REVIEW.md) if the change affects a risk.

Everything in the repository is written in English.

## How releases happen

A maintainer bumps the version, pushes a tag `vX.Y.Z` and approves the
publishing job in GitHub Actions. Before the tag, the maintainer reads the
summary of the CI run of that commit. The timing job writes a table there,
with the processor model, and a flagged case is in bold. That job never
fails the build, because shared runners are noisy, so nobody notices a flag
unless they read it. Version 1.1.1 shipped a Base64 encoder that the job
had flagged on AMD runners (risk R-15). The charts of the README are loaded from
that tag, so a release that changes the numbers also runs
`tool/build_charts.py` and updates the tag in the image addresses. A chart
that is redrawn between releases is loaded from `main` until the next
release pins it to its tag again, and it names `main` in its corner.
pub.dev accepts the upload through a short-lived OIDC token for this
repository. Nobody holds a publishing secret.

## Response times

Issues get a first answer within a week. The project has one maintainer, so
please be patient with larger reviews. If you would like to help maintain
the package, say so in an issue.
