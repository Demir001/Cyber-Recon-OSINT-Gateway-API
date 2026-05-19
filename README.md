<div align="center">
  <h1>🛡️ Cyber Recon & OSINT Gateway API</h1>
  <p><strong>A high-performance, enterprise-grade Open Source Intelligence (OSINT) and Cyber Reconnaissance Gateway built for RapidAPI.</strong></p>
</div>

---

## 📖 Overview

The Cyber Recon API is an advanced intelligence-gathering platform designed to extract, analyze, and aggregate comprehensive data about any target domain. Engineered for **speed, stealth, and reliability**, it serves as a powerful backend for security researchers, threat intelligence platforms, and corporate risk management tools.

This gateway features a **dual-layer caching system** (Memory + SQLite WAL) and a custom **Stealth Engine** powered by Puppeteer. It can seamlessly bypass WAFs and perform passive data collection without alerting targets, making it ideal for a premium SaaS offering on RapidAPI.

---

## ✨ Key Features

- **🥷 Enterprise Stealth Engine:** Bypasses modern anti-bot mechanisms using `puppeteer-extra-plugin-stealth` and `got-scraping`. Implements a custom semaphore logic to manage memory usage efficiently.
- **⚡ Multi-Layer Caching:** Delivers lightning-fast response times. A 24-hour TTL caching strategy utilizing `node-cache` and `sqlite3` prevents redundant processing, lowers operational costs, and respects upstream rate limits.
- **🧩 Modular Architecture:** Eight deeply specialized intelligence modules, from DNS enumeration to advanced threat intelligence, keeping the codebase clean and highly extensible.
- **🛡️ Resilient & Secure:** Features global error handling, graceful shutdown mechanisms to prevent memory leaks, and disabled identifying headers.

---

## 🚀 API Endpoints & Intelligence Modules

All endpoints are versioned under `/api/v1` and require a `domain` parameter (e.g., `example.com`).

| Endpoint | Module | Description |
| :--- | :--- | :--- |
| `GET /api/v1/dns/:domain` | **DNS Reconnaissance** | Extracts A, AAAA, MX, TXT, NS records and performs Whois lookups. |
| `GET /api/v1/network/:domain` | **Network Topology** | Maps infrastructure, hosting providers, IP geolocation, and ASN data. |
| `GET /api/v1/ssl/:domain` | **SSL/TLS Intelligence** | Analyzes certificate details, expiration dates, and issuing authorities. |
| `GET /api/v1/web/:domain` | **Web App Intelligence** | Identifies technologies, CMS, frameworks, and web server software. |
| `GET /api/v1/leak/:domain` | **Leak & Dorking** | Scans for exposed endpoints, sensitive directories, and past data breaches. |
| `GET /api/v1/archive/:domain` | **Archive Recon** | Retrieves historical snapshots and structural changes using the Wayback Machine. |
| `GET /api/v1/corporate/:domain` | **Corporate OSINT** | Gathers organizational details, associated emails, and corporate footprints. |
| `GET /api/v1/threat/:domain` | **Advanced Threat Intel** | Cross-references domain reputation against known threat feeds and blocklists. |

---

## 🛠️ Technology Stack

- **Core:** Node.js, Express.js
- **Scraping & Stealth:** Puppeteer, Puppeteer-Stealth, got-scraping
- **Caching & Storage:** node-cache (RAM), SQLite3 (Disk)
- **Networking:** Axios, whois-json

---

## ⚙️ Architecture Highlights

### The Stealth Engine (`core/stealthEngine.js`)
To prevent RAM exhaustion during heavy loads, the application uses a custom **Semaphore** to limit concurrent headless browser tabs (default: 5). It intercepts network requests to block unnecessary resources (images, fonts, stylesheets, media), ensuring rapid DOM loading and passive HTML extraction without triggering WAF defenses.

### Universal Controller (`controllers/reconController.js`)
A unified wrapper processes all incoming requests. It first queries the SQLite/Memory cache. On a **Cache HIT**, data is served instantly. On a **Cache MISS**, it delegates the task to the appropriate module, caches the result for 24 hours, and returns the structured payload.

---

## 💻 Getting Started

### Prerequisites
- Node.js (v16 or higher)
- npm or yarn

### Installation
1. **Clone the repository:**
   ```bash
   git clone [<your-repository-url>](https://github.com/Demir001/Cyber-Recon-OSINT-Gateway-API.git)
   cd rapidapi
   ```
2. **Install dependencies:**
   ```bash
   npm install
   ```
3. **Configuration:**
   Create a `.env` file in the root directory to configure the environment:
   ```env
   PORT=3000
   ```

### Running the Gateway
```bash
node index.js
```
*The server will boot up, initialize the SQLite database, spin up the Stealth Browser Engine, and listen on the configured port.*

---

## 🌐 RapidAPI Deployment
This project is pre-configured for RapidAPI integration. It handles CORS automatically, normalizes error responses, gracefully shuts down processes, and outputs strictly structured JSON, ensuring a seamless experience for your API consumers.

<div align="center">
  <i>Developed for seamless Cyber Reconnaissance and Threat Intelligence.</i>
</div>
