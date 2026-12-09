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
- [ ] `ml/features.py` (shared by training and engine)
- [ ] `ml/train.py`: HistGradientBoosting vs RandomForest vs LogisticRegression on PhiUSIIL
- [ ] Metrics, confusion matrix, ROC, size + latency in `ml/results/`
- [ ] Integrate as Layer 3 (up to +30), lazy-loaded

## Phase 3: Message checker
- [ ] `POST /check-message` (SMS/WhatsApp, Hinglish)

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
