# TrustLens Benchmark Results

- **Overall median scan time:** 9.7 ms
- **Clean-set (20 files) median scan time:** 9.57 ms
- **Clean-set false positives:** 0 / 20
- **Main process RSS memory:** 56.28 MB

## Four-Verdict Showcase

| Case | Lens | Expected | Actual | Severity | Time (ms) |
| --- | --- | --- | --- | --- | --- |
| verified_source | download | `verified_source` | `verified_source` | info | 855.02 |
| no_known_threats_pdf | document | `no_known_threats` | `no_known_threats` | info | 550.96 |
| no_known_threats_txt | download | `no_known_threats` | `no_known_threats` | info | 18.03 |
| unverified_double_ext | download | `unverified` | `unverified` | high | 114.69 |
| cannot_inspect_packed | download | `cannot_inspect` | `cannot_inspect` | medium | 44.21 |
| cannot_inspect_zip_bomb | download | `cannot_inspect` | `cannot_inspect` | high | 11.58 |
| cannot_inspect_encrypted_pdf | document | `cannot_inspect` | `cannot_inspect` | medium | 410.58 |
