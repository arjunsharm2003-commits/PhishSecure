# PhishSecure build progress

Each phase stops so the founder can test it. Tick items only after they are tested.

## Phase 1: Engine core
- [x] Layer 1: official registry (`engine/layers/official.py`, `data/official_domains.json`, `data/brands.json`)
- [x] Layer 2: lookalike detector (`engine/layers/lookalike.py`)
- [x] Layer 2b: hidden URLs + attack code in URLs (`engine/layers/url_payloads.py`)
- [x] Layer 4: Cloudflare 1.1.1.2 DNS, OpenPhish, Safe Browsing, RDAP + certificate age (`engine/layers/intel.py`)
- [x] All points/thresholds in `engine/scoring.py`, every point has an EN + HI reason
- [x] `POST /scan` + `GET /health` with Host / Origin / pairing-token checks (`engine/api.py`)
- [x] Gemini explanations with template fallback; empty keys are skipped (`engine/explain.py`)
- [x] Tests (`pytest -q`) and lint (`ruff`) pass
- [ ] Founder tested the 3 demo URLs from PowerShell

## Phase 2: ML URL model (Layer 3)
- [x] `ml/features.py` (shared by training and engine): 25 lexical features from the raw URL only; scheme and leading `www.` ignored (label leaks in PhiUSIIL)
- [x] `ml/train.py`: HistGradientBoosting vs RandomForest vs LogisticRegression on PhiUSIIL
- [x] Metrics, confusion matrix, ROC, size + latency in `ml/results/` (`metrics.json`, `comparison.csv`, `confusion_matrix.png`, `roc.png`)
- [x] Bias check + fix: legitimate URLs had a path 0% of the time (phishing 28.2%), and were 100% `https://www.`. Before the fix all 5 check URLs scored 100; after, 3-16 (0 ML points)
- [x] Integrate as Layer 3 (`engine/layers/ml_model.py`): lazy-loaded, up to +30 (only when probability >= 0.5), never on an official domain, skipped if `ml/model.joblib` is missing
- [x] Tests (`python -m pytest -q`, 56 pass) and lint (`python -m ruff`) pass
- [ ] Founder ran `python ml/train.py` and checked the plots / table
- [ ] Founder tested Layer 3 via `POST /scan`

Notes
- `ml/model.joblib` is gitignored (`*.joblib`): run `python ml/train.py` once after cloning (about 2 min).
- scikit-learn pinned to 1.9.1: Windows App Control blocks a DLL in 1.10.0 on this PC.
- With the model loaded, the demo URL `http://203.0.113.7/verify-account` scores 70 (dangerous), not 40 (suspicious): rules 40 + ML 30. Tests stub the model, so they still expect "suspicious".
- Honest accuracy is lower than the 99% often quoted for PhiUSIIL, because those numbers use leaky columns (page content, https, www). Ours uses the URL string only.

## Phase 3: Message checker
- [x] `engine/message_check.py` + `POST /check-message` (token required, text 1-5,000 chars). Verdicts: safe / suspicious / scam (same 30 / 70 thresholds)
- [x] Links in the message (up to 5, with or without `http://`) go through the URL layers via `scanner.assess_url()`; the riskiest link adds its own score. Names like "Mr.Sharma" and email addresses are not treated as links
- [x] Scam phrase groups in `engine/scoring.py` (`MESSAGE_PATTERNS`), English + Hinglish + Devanagari: urgency +15, account-block threat +20, KYC/PAN/Aadhaar +25, OTP/PIN/CVV request +35, refund/prize +20, police/agency claim +20, "digital arrest" / arrest / drugs parcel +60, remote-control app / `.apk` +30. Each group counts once; the reason shows what matched
- [x] OTP safety tips ("Do not share your OTP", "OTP kisi ko mat batao") are not counted as requests
- [x] Gemini explanation with a message-specific prompt; only our reason sentences are sent, never the message text. Template fallback is never cached (only Gemini answers are). Message text is not stored
- [x] Tests (`python -m pytest -q`, 72 pass) and lint (`python -m ruff`) pass
- [ ] Founder tested the 3 demo messages from PowerShell

## Phase 4: Desktop app
- [ ] Tray app (pystray) + CustomTkinter window (History, Quarantine, Email, Message, Settings)
- [ ] Download guard (Layer 6): watchdog, hashing, file checks, VirusTotal lookup
- [ ] Quarantine with restore/delete
- [ ] Notifications (plyer)

## Phase 5: Chrome extension
- [ ] Navigation hook (`background.js`) + warning page
- [ ] Popup with verdict badge and engine status
- [ ] Pairing token + fixed extension ID (`"key"`), set `extension_id` in config

## Phase 6: Email check (Layer 7)
- [ ] Paste headers / open `.eml` in the app
- [ ] Gmail "Show original" banner

## Phase 7: Finishing
- [ ] Layer 5 page check
- [ ] "Protect my whole PC" DNS switch
- [ ] Scareware lock detector (only if confirmed)
- [ ] `data/test_urls.csv` + full tests
- [ ] Fictional "Bharat Demo Bank" demo page
- [ ] README update
