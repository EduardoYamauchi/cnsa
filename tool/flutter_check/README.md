# Flutter device check

A small Flutter app that runs a self-test of `package:cnsa` on a phone or a
simulator. It answers one question: does the package produce the same bytes
inside a Flutter app on iOS and Android as it does on the Dart VM?

The self-test uses only the public API. It starts with the checks of
`CnsaSelfTest.run()`, the self-test the package ships. Then it compares ten
deterministic outputs with values computed on the Dart VM, the key files
among them, and exercises every algorithm with fresh randomness from the
device.

## Running it

The platform folders are not in the repository. Create them once:

```sh
cd tool/flutter_check
flutter create --platforms=ios,android --project-name cnsa_flutter_check .
```

Then run the integration test on a device, simulator or emulator:

```sh
flutter devices
flutter test integration_test/self_test_test.dart -d <device-id>
```

`flutter run -d <device-id>` shows the same results on screen.

With Flutter 3.44 and Xcode 27 the iOS build stopped with "The iOS Simulator
deployment target is set to 13.0, but the range of supported deployment
target versions is 15.0 to 27.2.x". Setting `IPHONEOS_DEPLOYMENT_TARGET` to
15.0 in `ios/Runner.xcodeproj/project.pbxproj` let it build.

## Results so far

| Target | System | Result |
| --- | --- | --- |
| iPhone 17 Pro simulator, arm64 | iOS 26.5, Flutter 3.44, Dart 3.12 | 25 of 25 checks pass |
| Pixel 7 emulator, arm64 | Android 14 (API 34), Flutter 3.44, Dart 3.12 | 25 of 25 checks pass |

Both runs were debug builds on a simulator and an emulator, with version
1.1 of the package, whose self-test has nine checks. Version 1.2.0 adds a
tenth, for HMAC and HKDF, so the app now runs 26 checks. That count has not
been run on these devices yet. A release build
on a physical phone has not been tested yet.
