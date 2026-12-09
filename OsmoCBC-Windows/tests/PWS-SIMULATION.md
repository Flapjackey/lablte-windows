# Offline PWS lifecycle simulation

This is a synthetic, in-memory test model, not an implementation of CMAS or 3GPP wire protocols. It never uses sockets, SDR hardware, LTE processes or physical phones.

Run from repository root with Python 3.8 or newer:

    python OsmoCBC-Windows/tests/pws_simulator.py

After configuring the existing Windows CBC project with BUILD_TESTING=ON and Python available:

    ctest --test-dir build/osmo-cbc -C Release -R "^pws-simulation-no-rf$" --no-tests=error --output-on-failure

The tests cover synthetic JSON roundtrip, publish, duplicate suppression, conflicting revisions, replacement, cancellation, stale replay, cancellation before publication, independent event identifiers, and malformed input. The four stages now maintain independent in-memory state stores. They are not actual network nodes. Six additional tests cover interruption, explicit retry, cancellation during a partial failure, superseding revisions, corrupted input and state isolation.

The simulation uses private synthetic event identifiers and [SIM] text. It does not generate SBc-AP, S1AP or RRC PDUs, alter SIB12, trigger paging, or deliver real warnings. Production LTE and the existing encrypted game-alert channel are unchanged.

Validation: 16 Python unit tests passed on Windows Server 2022 in GitHub Actions run 48387075220. Windows CBC CTest integration is not yet verified by this run. No claim of end-to-end CMAS interoperability is made.

## Stage 2: decoder-only ASN.1 regression

The separate srsRAN test target `pws_decoder_no_rf_test` checks that the existing RRC SIB12 and S1AP warning request, response and cancellation decoders reject zero-length and one-byte buffers. It exercises decoding only, not warning generation or delivery.

In an already configured full srsRAN build (not the EPC-component-only build):

    cmake --build build/core --target pws_decoder_no_rf_test
    ctest --test-dir build/core -C Release -R "^pws_decoder_no_rf_test$" --no-tests=error --output-on-failure

Keep radio hardware disconnected. Only the named test executable is run. The test target links the existing ASN.1 libraries and does not start the station.

Stage 2 validation: GitHub Actions run 48387075220 compiled and passed pws_decoder_no_rf_test, s1ap_asn1_test, rrc_asn1_test and asn1_utils_test on Ubuntu 22.04. These tests do not establish end-to-end CMAS interoperability or Windows compatibility of the srsRAN C++ libraries.

## Stage 3: native Windows CBC regression

The next validation adds the existing CBC codec unit test and the synthetic loopback integration suite to CI. The integration harness uses only local fixture peers at 127.0.0.1 and does not launch srsRAN station processes. This tests the existing CBC companion separately from the LTE core. No new network protocol or radio behavior is introduced.

From the repository root, with Visual Studio 2022, CMake and Python installed:

    cmake -S OsmoCBC-Windows -B build/cbc-no-rf -G "Visual Studio 17 2022" -A x64 -DBUILD_TESTING=ON
    cmake --build build/cbc-no-rf --config Release --target cbc-tests osmo-cbc
    ctest --test-dir build/cbc-no-rf -C Release -R "^protocol-and-config$" --no-tests=error --output-on-failure
    ctest --test-dir build/cbc-no-rf -C Release -R "^windows-integration$" --no-tests=error --output-on-failure

Build dependencies require Internet access; runtime tests are loopback-only. Do not connect radio hardware. Native CBC CI passed in GitHub Actions run 48387873129: both protocol-and-config and windows-integration succeeded, together with the Python and ASN.1 jobs.

## Stage 4: deterministic synthetic failure scenarios

The separate pws_scenario_test.py suite adds 12 tests of virtual deadlines, bounded attempt counts, confirmation only after all simulated stages accept, supersession, cancellation and partial-state reporting. A timeout does not imply rollback. No actual 3GPP protocol, network transport or hardware is implemented. Run from repository root:

    python OsmoCBC-Windows/tests/pws_scenario_test.py

CTest target: pws-scenarios-no-rf. Together with the original 16 tests, this gives 28 Python test cases. Stage 4 passed in GitHub Actions run 48388813983 together with the native Windows CBC and Linux ASN.1 jobs.

## Stage 5: strict input validation and guarded test runner

The private JSON decoder now rejects duplicate keys, nonfinite constants, non-UTF-8 encodings and invalid Unicode scalar values. Excessive nesting is reported as invalid input. The new validation suite includes boundary checks, all truncated prefixes of a synthetic frame, seeded invalid bytes and isolation of model instances. The unified runner adds three audit-guard tests and blocks socket operations, process creation and selected native library loading in the Python test process. This is defense in depth, not a system-level security sandbox. Native CBC loopback tests run separately and are unaffected.

    python OsmoCBC-Windows/tests/pws_offline_runner.py

CTest target: pws-guarded-no-rf. CI publishes a Markdown test summary. There are 45 Python test methods in total (16 lifecycle, 12 scenarios, 14 validation, 3 guard). Stage 5 passed in GitHub Actions run 48389745216: 45 Python tests completed in 0.019 seconds, with all three CI jobs successful. No production LTE source, protocol encoder, radio configuration or phone delivery path is changed.

## Stage 6: offline validation acceptance checklist

CI now invokes each of the three Python CTest registrations independently. A missing registration fails the build. The guarded runner also checks a minimum test count per suite, checks that all discovered tests actually ran, and treats skips as failures. These checks passed in GitHub Actions run 48390451075.

| Acceptance criterion | Evidence |
| --- | --- |
| Synthetic lifecycle and failure scenarios | 45 Python tests passed in run 48389745216 |
| Existing CBC codecs and loopback integration on Windows | Passed in run 48389745216 |
| Existing ASN.1 regressions and incomplete-input rejection on Linux | Passed in run 48389745216 |
| All three Python CTest registrations | Passed in run 48390451075 |
| Native Windows srsRAN C++ compatibility | Not established by these jobs |
| Production CMAS delivery and 3GPP interoperability | Not implemented or demonstrated by this suite |

Scope boundary: this is an offline regression baseline, not a restored CMAS service. Passing these checks does not justify enabling real alerts, radio transmission or claiming interoperability. Do not treat simulator completion as completion of production CMAS.

## Stage 7: native decoder acceptance gate

The fixed decoder regression now emits eight labeled verdicts for the existing zero-length and one-byte negative fixtures. CI checks the executable exit status and validates the complete report with `pws_native_acceptance.py` before running the guarded model on the same Linux runner. Missing, duplicate, malformed and unexpectedly accepted fixture results fail the gate. The parser also has eight standalone unit tests using synthetic reports.

This connects test evidence across native and Python components. It is not a production protocol bridge: no decoded warning payload, real transport, live station, or RF output is involved. The new native-to-Python CI gate is pending its first run.
