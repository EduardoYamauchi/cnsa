# Classical baseline

Times the public-key algorithms of CNSA 1.0, the suite that CNSA 2.0
replaces: ECDH and ECDSA on P-384 and RSA with 3072-bit keys. It uses
[pointycastle](https://pub.dev/packages/pointycastle), a pure Dart library,
so the numbers come from the same language and compiler as
`benchmark/benchmark.dart` and can sit next to them.

It is a separate package because `cnsa` has no dependencies and must not gain
one for a benchmark.

```sh
cd benchmark/baseline
dart pub get
dart compile exe bin/baseline.dart -o /tmp/cnsa1_baseline
/tmp/cnsa1_baseline [--json]
```

The method is the one of the main benchmark: each operation is timed call by
call for about one second, and the report gives the median and the 5th and
95th percentiles.

This is a baseline for scale. pointycastle is written for portability, and
a tuned implementation of the same algorithms would be faster.
