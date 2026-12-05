// With the scheme's code coverage on, Xcode compiles every target and package product with
// coverage instrumentation, for build and build-for-testing alike (not for archive), and a
// target cannot opt out for the package code it links. An instrumented program writes
// "default.profraw" into its working directory when it exits, which for
// `passstore scan --staged` in a pre-commit hook is the repository. Naming the profile file
// here (the symbol the profile runtime reads, as `-fprofile-instr-generate=<path>` would)
// sends it to /dev/null instead.
//
// Archives are not instrumented and never read this symbol;
// scripts/xcode/verify-embedded-helpers.sh fails an archive whose embedded tool is.
char __llvm_profile_filename[] = "/dev/null";
