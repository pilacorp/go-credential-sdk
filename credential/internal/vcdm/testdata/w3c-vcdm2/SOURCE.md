# Provenance of the W3C VC Data Model 2.0 test inputs

`input/` is `tests/input` of the W3C Verifiable Credentials Data Model v2.0
test suite, copied whole and unmodified. W3C wrote each file and its verdict:
a name ending `-ok` is a conforming document, one ending `-fail` or
`-fail-or-inject` is not.

- Repository: https://github.com/w3c/vc-data-model-2.0-test-suite
- Commit: 62836458636bd1b8309214626ec8fc85de43f8bd
- Licence: W3C 3-clause BSD License (2008), `LICENSE.md` beside this file. The
  suite is dual-licensed and this repository takes that one.

`credential-validUntil-validFrom-ok.json` and `-fail.json` hold the
placeholders `PAST DATE` and `FUTURE DATE`. The suite replaces them when it
runs, and so does `w3c_fixtures_test.go`; the files stay as published.
