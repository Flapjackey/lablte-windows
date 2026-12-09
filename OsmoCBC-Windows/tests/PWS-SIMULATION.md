# Offline PWS lifecycle simulation

This is a synthetic, in-memory test model, not an implementation of CMAS or 3GPP wire protocols. It never uses sockets, SDR hardware, LTE processes or physical phones.

Run from repository root with Python 3.8 or newer:

    python OsmoCBC-Windows/tests/pws_simulator.py

After configuring the existing Windows CBC project with BUILD_TESTING=ON and Python available:

    ctest --test-dir build/osmo-cbc -C Release -R "^pws-simulation-no-rf$" --no-tests=error --output-on-failure

The tests cover synthetic JSON roundtrip, publish, duplicate suppression, conflicting revisions, replacement, cancellation, stale replay, cancellation before publication, independent event identifiers, and malformed input. The four named stages are trace labels, not independent network nodes.

The simulation uses private synthetic event identifiers and [SIM] text. It does not generate SBc-AP, S1AP or RRC PDUs, alter SIB12, trigger paging, or deliver real warnings. Production LTE and the existing encrypted game-alert channel are unchanged.

Validation: 10 Python unit tests passed in a non-Windows environment. Windows CTest integration has not been executed. No claim of end-to-end CMAS interoperability is made.

## Stage 2: decoder-only ASN.1 regression

The separate srsRAN test target `pws_decoder_no_rf_test` checks that the existing RRC SIB12 and S1AP warning request, response and cancellation decoders reject zero-length and one-byte buffers. It exercises decoding only, not warning generation or delivery.

In an already configured full srsRAN build (not the EPC-component-only build):

    cmake --build build/core --target pws_decoder_no_rf_test
    ctest --test-dir build/core -C Release -R "^pws_decoder_no_rf_test$" --no-tests=error --output-on-failure

Keep radio hardware disconnected. Only the named test executable is run. The test target links the existing ASN.1 libraries and does not start the station.

Stage 2 validation: all 10 previous Python tests were rerun successfully on a copy matching the Git blob SHA. The new C++ source and CMake registration were inspected, but could not be compiled here because the full source checkout and dependencies are unavailable. The new decoder tests must be treated as unverified until built and run. This does not implement CMAS interoperability.
