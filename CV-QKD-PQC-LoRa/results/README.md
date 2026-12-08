# Results

No measurement CSVs were present in the supplied archives. The two PNG files are explicitly labeled placeholders, not experimental plots. After collecting approved measurement logs, generate real plots using:

```bash
python -m pip install matplotlib
python results/plot_results.py runtime/alice/measurements_alice.csv runtime/bob/measurements_bob.csv
```

The script reports mean and sample standard deviation for available finite values; use logs from successful runs only. Review all outputs before public release.
