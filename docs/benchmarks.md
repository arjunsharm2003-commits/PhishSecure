# PhishSecure benchmarks

Measured on 2026-12-10 on the demo laptop: AMD Ryzen 5 5600H, 16 GB RAM (15 GB usable), SSD, Windows 11 Pro, Python 3.14.10. These replace the test-server figures in `docs/PRD.md` §5.

| What | Result | How it was measured |
|---|---|---|
| `POST /scan`, uncached (first scan of a URL) | **222 ms** median (min 183, p90 318, max 593) | 20 real legitimate URLs from `data/test_urls.csv` with a fresh `?bench=` tag, so none was in the verdict cache. Round trip over HTTP to the running `python -m engine`, real network (Cloudflare DNS, Safe Browsing). Engine-side median 208 ms |
| `POST /scan`, cached | **12 ms** median (min 4, p90 25, max 28) | The same 20 URLs again (all answered from the SQLite cache). Engine-side median 1.9 ms; the rest is HTTP |
| ML model file size | **155 KB** | `ml/model.joblib` (HistGradientBoosting + feature names) |
| ML model load time | **136-162 ms** for `joblib.load`, plus 1.2-1.5 s to import scikit-learn the first time | Fresh Python process, 2 runs. Happens once, on the first URL that reaches Layer 3 (lazy load) |
| ML prediction time | **0.9-1.2 ms** per URL | Median of 200 runs of `url_features()` + `predict_proba()` on one URL, after a warm-up, 2 runs |
| SHA-256 of a 1 GB file | **1.10 s** (about 930 MB/s) | `engine.download_guard.hasher.sha256_file` (1 MB pieces) on a 1 GB file of random bytes written just before (so partly from the Windows file cache). The file was deleted afterwards |
| App RAM when idle | **124 MB** working set (942 MB committed / private) | `Get-Process` on the running `python -m engine` (Tk window + tray + API + download guard, ML model loaded), idle. The committed figure is address space reserved by numpy / scikit-learn, not RAM in use |
| App CPU when idle | 0.16 s of CPU in 10 s (1.6% of one CPU thread, about 0.1% of the whole 12-thread CPU) | `Get-Process` CPU time before and after 10 idle seconds |
| Tests | **203 tests pass** | `python -m pytest -q` (10.1 s) |

Notes

- Uncached `/scan` time is mostly the network: one Cloudflare DNS query and one Safe Browsing call. Official sites skip the ML model, and domain-age / certificate checks only run when a score is 30-69.
- The PRD target "RAM < 200 MB" is met (124 MB working set). The target "`/scan` p95 for a cached verdict < 50 ms" is met (max 28 ms over 20).
- How to repeat: the timing scripts were one-off measurements and are not part of the app. `/scan` was called with the pairing token from `%LOCALAPPDATA%\PhishSecure\config.json`; the token is never printed.
