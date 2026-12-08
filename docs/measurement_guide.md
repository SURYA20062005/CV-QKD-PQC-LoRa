# Measurement guide

Adapted from the supplied Alice and Bob measurement notes; original timing instrumentation is retained.

Run Bob first and Alice second. Repeat for at least five successful sessions, verifying matching experimental keys. CSV files are appended under each endpoint's runtime directory. Preserve raw CSVs privately and publish only approved, sanitized results.

- `handshake_alice_full_s`: begins before ML-KEM key generation.
- `handshake_bob_full_s`: begins before waiting for M1; its interval differs from Alice's.
- `message_3000/3001/3002_send_s` or `receive_s`: individual handshake messages.
- `syndrome_only_send_s` (Bob) / `syndrome_only_receive_s` (Alice): syndrome traffic.
- `message_1000..1003_*_s`: four syndrome messages.
- `postprocessing_wall_s`: local post-processing interval.

Send timers include ACK/retransmission waits. Receive timers include local waiting and must not be added to send timers as a total latency. Compare like-for-like measurements and report run counts and dispersion. The source uses simulated quantum data, not a physical QKD link.
