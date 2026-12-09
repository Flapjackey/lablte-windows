# Offline PWS lifecycle simulation

This is a synthetic, in-memory test model, not an implementation of CMAS or 3GPP wire protocols. It never uses sockets, SDR hardware, LTE processes or physical phones.

Run from repository root with Python 3.8 or newer:

    python OsmoCBC-Windows/tests/pws_simulator.py

After configuring the existing Windows CBC project with BUILD_TESTING=ON and Python available:

    ctest --test-dir build/osmo-cbc -C Release -R "^pws-simulation-no-rf$" --no-tests=error --output-on-failure

The tests cover synthetic JSON roundtrip, publish, duplicate suppression, conflicting revisions, replacement, cancellation, stale replay, cancellation before publication, independent event identifiers, and malformed input. The four named stages are trace labels, not independent network nodes.

The simulation uses private synthetic event identifiers and [SIM] text. It does not generate SBc-AP, S1AP or RRC PDUs, alter SIB12, trigger paging, or deliver real warnings. Production LTE and the existing encrypted game-alert channel are unchanged.

Validation: 10 Python unit tests passed in a non-Windows environment. Windows CTest integration has not been executed. No claim of end-to-end CMAS interoperability is made.
