# WebSweep — Autonomous Deep-Crawler & AI Verifier

Sistem otonom **Tim Hitogiri (`CWGTTQ`)** untuk **Hackathon Berantas Web Ilegal di Indonesia (IMPHNEN Anti-Judol, 6–7 Des 2026)**.

## Fitur Utama
- **Exact IMPHNEN Canonicalizer & EntryValidator** ([canonicalizer.py](src/websweep/canonicalizer.py)): 100% mengikuti aturan resmi panitia (buang `http/https`, `www.`, `?query`, `#fragment`, trailing `/`, lowercase domain, pertahankan subdomain non-`www` & path *case-sensitive*; tolak IP, port, auth, `localhost`, dan > 300 karakter).
- **Autonomous Discovery**: Real-time **Certificate Transparency (CertStream)** untuk menangkap domain & subdomain baru lahir, ditambah **Passive Graph Pivoting** (AMP mirror, outbound mirror, link-in-bio hub, dan `crt.sh` sibling subdomain).
- **Two-Tier Polite Crawler**: Tier 1 `httpx` + `selectolax` super cepat & Tier 2 Playwright Chromium sandbox (otomatis hemat RAM di `e2-micro`). Mematuhi hukum & aturan hackathon: rate-limit per host, auto-filter *Internet Positif / TrustPositif*, dan **tidak pernah** mencoba bypass CAPTCHA/WAF.
- **Hybrid AI Verifier (DeepSeek Uncensored / Netra Runtime)**: Stage 1 heuristik lokal (0 token) + Stage 2 DeepSeek OpenAI-compatible API dengan output JSON ketat, generator `short_note_140` (≤ 140 karakter), PII redactor, dan *closed-loop autonomous keyword learning*.
- **Team Hitogiri Submit Hub** (`:8000`): Dashboard paralel untuk 4 anggota tim dengan **Batch Lock 20 Link** (0 duplikat internal), timer **jeda 3 detik**, mode **Single + Catatan ≤ 140 Karakter**, antrean review manusia, dan ekspor CSV/JSON.

---

## Cara Deploy Full Stack \$0 di GCP Compute Engine (3 Menit)

Jalankan di **Google Cloud Shell** kamu:

### 1. Buat VM Compute Engine
- **Opsi Always Free \$0 permanen (`e2-micro`, US):**
  ```bash
  gcloud compute instances create websweep-vm \
    --zone=us-central1-a \
    --machine-type=e2-micro \
    --image-family=ubuntu-2404-lts-amd64 \
    --image-project=ubuntu-os-cloud \
    --boot-disk-size=30GB \
    --boot-disk-type=pd-standard \
    --tags=websweep-web

  gcloud compute firewall-rules create allow-websweep-8000 \
    --allow=tcp:8000 \
    --target-tags=websweep-web
  ```
- *(Atau jika masih punya kredit Free Trial \$300 GCP dan ingin performa 4 GB RAM, ganti `--zone=asia-southeast1-b --machine-type=e2-medium --boot-disk-type=pd-balanced`.)*

### 2. Masuk ke VM & Jalankan Skrip Setup Otomatis
```bash
gcloud compute ssh websweep-vm --zone=us-central1-a
```
Di dalam VM:
```bash
git clone https://github.com/avipfirdaus/WebSweep.git
cd WebSweep
bash deploy/gcp_setup.sh
```
Skrip ini otomatis membuat **swap 2 GB** (jika `e2-micro`), menginstal Python + Playwright Chromium, dan menjalankan `websweep-worker` + `websweep-web` 24/7 via `systemd`.

### 3. Pasang API Key DeepSeek Uncensored (Netra Runtime)
Setelah mendapat API Key dari panitia / `app.netra.sh`:
```bash
nano ~/WebSweep/.env
# Isi LLM_BASE_URL, LLM_API_KEY, dan LLM_MODEL
sudo systemctl restart websweep-worker websweep-web
```

### 4. Hapus VM Setelah Hackathon Selesai (7 Des 2026)
```bash
gcloud compute instances delete websweep-vm --zone=us-central1-a
```
