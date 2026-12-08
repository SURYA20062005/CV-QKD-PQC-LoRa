# CV-QKD with Post-Quantum Authentication over LoRa

Research prototype implementing GG02-inspired continuous-variable quantum key distribution (CV-QKD) post-processing with post-quantum authenticated classical communication between two Raspberry Pi nodes using LoRa.

> **Research demonstration only.** The quantum observations are simulated locally using a fixed random seed. The generated experimental key is not a secret QKD key. This implementation is not a security-certified system.

## System architecture

![System architecture](docs/architecture.png)

## Features

- Signed ephemeral ML-KEM-512 handshake with pre-provisioned Falcon-512 public keys.
- HKDF-SHA256 directional key derivation, truncated HMAC-SHA256 key confirmation and AES-256-GCM application-message protection.
- Stop-and-wait LoRa fragmentation, acknowledgements and retransmission.
- Gaussian sample simulation, quadrature selection, diagnostic parameter estimation and four-slice LDPC reverse reconciliation.
- SHA3-256 verification (128-bit truncated digest) and SHAKE-256-expanded Toeplitz hashing for experimental privacy amplification.
- CSV timing instrumentation and a standalone simulation with graphical interface.

## Protocol flow

![Protocol flow](docs/protocol_flow.png)

## Repository layout

| Directory | Contents |
|---|---|
| `alice/`, `bob/` | Endpoint programs |
| `common/` | Shared numerical helpers and supplied SX126X driver |
| `simulation/` | Standalone CLI and GUI |
| `data/` | Shared sparse 5000 × 10000 LDPC matrix |
| `docs/` | Architecture, setup and measurement documentation |
| `results/` | Plotting templates and measurement status |

## Installation

Use a compatible Raspberry Pi OS and Python environment on both endpoints. See [hardware setup](docs/hardware_setup.md) for native liboqs, GPIO and UART prerequisites. From the repository root:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

For standalone simulation only, install `numpy` and `scipy`; the GUI additionally requires Tkinter.

```bash
python simulation/simulator.py
python simulation/gui.py
```

## Running the LoRa prototype

1. Copy the complete repository to both Raspberry Pis.
2. Run each endpoint once to generate its Falcon keypair. Copy only the public key to the peer's runtime directory using a trusted channel. Never transfer the secret key.
3. Start Bob first, then Alice on the other Pi.

```bash
# Bob's Raspberry Pi
python bob/bob_GG02_Falcon_HKDF_AESGCM.py
# Alice's Raspberry Pi (separate device)
python alice/alice_GG02_Falcon_HKDF_AESGCM.py
```

The same scripts can be opened and run in Thonny using the configured interpreter. Default output locations are `runtime/alice/` and `runtime/bob/`; `QKD_KEY_DIR` optionally overrides the local runtime directory.

## Performance evaluation

The code records handshake, transmission, reconciliation and privacy-amplification timings. No raw measurement CSVs were supplied with this release package, so no measured performance claims or numerical plots are included. See [measurement guide](docs/measurement_guide.md) and [results](results/README.md).

## Limitations

- Both endpoints reconstruct simulated Gaussian observations with a public fixed seed; no physical quantum channel is implemented.
- Parameter estimates are diagnostic; the nominal key-length calculation is not a finite-size composable security analysis and does not establish secrecy after all disclosure.
- The standalone simulator reports reconciliation output, not a validated secret key.
- Hardware interoperability and security have not been independently validated after repository reorganization.
- The configured radio frequency is 915 MHz; use only settings and equipment permitted in your jurisdiction.

## Credits and citation

Repository preparation: Surya N. Research contributors and institutional acknowledgement must be confirmed with the project team before public release. See [CITATION.cff](CITATION.cff). The supplied SX126X driver requires a separate provenance and redistribution-rights check.

## License

No open-source license has been granted in this package. See [LICENSE](LICENSE). Obtain approval from all relevant rights holders before publishing.
