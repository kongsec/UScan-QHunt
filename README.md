# URLScan Cyborg Query Forge

> FREE-plan compatible phishing & brand impersonation query engineering for [urlscan.io](https://urlscan.io) — passive only, zero backend.

---

## What it does

You supply a **Target Domain** (the brand's real domain, e.g. `google.com`) and a **Brand Name** (e.g. `Google`).  
The tool generates up to **35 optimised search queries** you can paste directly into [urlscan.io/search](https://urlscan.io/search/) to hunt phishing pages, typosquatted domains, and brand impersonation attempts.

### Strict FREE-plan compatibility

Only these operators are ever emitted:

| Operator | Example |
|---|---|
| `page.url:"..."` | `page.url:"gmail"` |
| `page.domain:"..."` | `page.domain:"google-login"` |
| `page.title:"..."` | `page.title:"Sign in"` |
| `filename:"..."` | `filename:".apk"` |
| `AND` | `… AND …` |
| `NOT` | `NOT page.domain:"google.com"` |

❌ Never emitted: `page.body:`, `OR`, regex `/…/`, wildcard operators (all enterprise-only).

---

## Features

| Feature | Detail |
|---|---|
| **AI Suggestions** | Deterministic product-keyword mapping for Google, Microsoft, Apple, Meta, Amazon, PayPal |
| **Campaign Mode** | Presets: Credential Harvest, Suspension/Verification, Product Impersonation, Malware/APK, TLD Sweep |
| **Confidence Scoring** | High / Med / Low heuristic badge per query |
| **Query Modules** | TLD abuse, APK/malware, product impersonation, homoglyph variants — all optional toggles |
| **Noise Reduction** | Optionally exclude CDN/hosting noise domains |
| **Extra Exclusions** | Free-text box, one domain per line |
| **Typing Reveal** | Animated character-by-character rendering (disable for instant) |
| **Export** | Download as `.json` or `.txt` |
| **Self-test** | On every generation, validates: no forbidden tokens, exclusion present, no duplicates |
| **Reduced-Motion** | Full `@media (prefers-reduced-motion: reduce)` support |
| **Zero dependencies** | No frameworks, no CDN, no npm, no backend |

---

## Quickstart (local)

```bash
git clone https://github.com/YOUR_USERNAME/urlscan-free-query-generator.git
cd urlscan-free-query-generator
# Open index.html directly in your browser — no build step needed
open index.html
```

---

## Deploy to GitHub Pages

### Option 1 — Automatic (recommended)

1. Push the repo to GitHub.
2. Go to **Settings → Pages**.
3. Under **Build and deployment**, set **Source** to `Deploy from a branch`.
4. Select branch `main` (or `master`) and folder `/ (root)`.
5. Click **Save**.
6. Your site will be live at:  
   `https://YOUR_USERNAME.github.io/urlscan-free-query-generator/`

### Option 2 — GitHub Actions

Create `.github/workflows/pages.yml`:

```yaml
name: Deploy to GitHub Pages
on:
  push:
    branches: [main]
jobs:
  deploy:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      pages: write
      id-token: write
    environment:
      name: github-pages
      url: ${{ steps.deployment.outputs.page_url }}
    steps:
      - uses: actions/checkout@v4
      - uses: actions/configure-pages@v4
      - uses: actions/upload-pages-artifact@v3
        with:
          path: .
      - id: deployment
        uses: actions/deploy-pages@v4
```

---

## Project structure

```
urlscan-free-query-generator/
├── index.html   ← Single-page app shell
├── styles.css   ← Cyborg AI Console theme (CSS variables, glassmorphism, neon)
├── app.js       ← All logic: generation, scoring, export, self-test
└── README.md    ← This file
```

---

## Usage tips

- **Start broad** — urlscan.io FREE results are capped; use the most specific queries first.
- **Chain runs** — run a TLD Sweep first, then investigate suspicious domains with a Credential Harvest campaign.
- **Review manually** — queries are passive; always verify hits before acting.
- **Noise Reduction toggle** — enable it when results are polluted by CDN-hosted pages.
- **Extra Exclusions** — add known-safe subdomains of the brand (e.g. `accounts.google.com`) to filter false positives.

---

## Disclaimer

> Passive query generation only. No scanning is performed. Validate results manually.  
> This tool is not affiliated with urlscan.io.
