# Hardware setup

Two Raspberry Pi devices (target: Raspberry Pi 5), two compatible SX126X UART LoRa HATs, antennas and power supplies are required. The supplied driver uses BCM GPIO 22 and 27 and UART at 9600 baud. Enable the hardware UART, disable a conflicting serial login console, and confirm `/dev/ttyAMA0` is the correct device on both boards.

| Source configuration | Value |
|---|---|
| Frequency | 915 MHz |
| Transmit power | 22 dBm |
| Air speed | 2400 bps |
| Application ciphertext chunk | 180 bytes |
| Retry limit | 5 attempts |
| ACK timeout | 5 seconds |

Check local radio regulations and hardware compatibility before transmitting. These are inherited source settings, not a recommendation for legal operation in India or elsewhere. Use matched permitted settings on both nodes.

The supplied driver imports `RPi.GPIO`; on Pi 5 a compatible GPIO implementation (such as an appropriate rpi-lgpio installation) may be needed. Do not install competing GPIO providers in the same environment. Native liboqs and matching Python bindings must expose `ML-KEM-512` and `Falcon-512`. Consult https://github.com/open-quantum-safe/liboqs-python for installation details. Tkinter is an optional OS package for the simulation GUI.

## Public-key provisioning

Run each endpoint once. Transfer `alice_falcon_public.key` to Bob's runtime directory and `bob_falcon_public.key` to Alice's runtime directory through an authenticated out-of-band channel. Verify fingerprints independently. Keep all secret keys local. Restart Bob, then Alice. Check that both endpoints report successful verification and matching experimental key fingerprints.
