const puppeteer = require('puppeteer-extra');
const StealthPlugin = require('puppeteer-extra-plugin-stealth');
const { executablePath } = require('puppeteer');

// Stealth plugin'i ekle
puppeteer.use(StealthPlugin());

class Semaphore {
    constructor(max) {
        this.max = max;
        this.count = 0;
        this.waiting = [];
    }
    async acquire() {
        if (this.count < this.max) {
            this.count++;
            return;
        }
        return new Promise(resolve => this.waiting.push(resolve));
    }
    release() {
        if (this.waiting.length > 0) {
            const next = this.waiting.shift();
            next();
        } else {
            this.count--;
        }
    }
}

class StealthEngine {
    constructor() {
        this.browser = null;
        this.isInitializing = false;
        this.initPromise = null;
        this.semaphore = new Semaphore(5); // Maximum 5 concurrent tabs to prevent RAM exhaustion
    }

    /**
     * Tarayıcıyı singleton mantığıyla başlatır.
     * Üretim ortamında kaynak tüketimini azaltmak için bir kez başlatılır.
     */
    async init() {
        if (this.browser) return this.browser;

        if (this.isInitializing) {
            return this.initPromise;
        }

        this.isInitializing = true;
        this.initPromise = (async () => {
            try {
                this.browser = await puppeteer.launch({
                    headless: "new", // Yeni headless mod (daha performanslı ve stealth için iyi)
                    // executablePath: executablePath(), // Yorum satırına alındı
                    args: [
                        '--no-sandbox',
                        '--disable-setuid-sandbox',
                        '--disable-dev-shm-usage',
                        '--disable-accelerated-2d-canvas',
                        '--no-first-run',
                        '--no-zygote',
                        '--single-process', // Memory limitli ortamlar için bazen gerekebilir
                        '--disable-gpu',
                        '--hide-scrollbars',
                        '--mute-audio',
                        '--disable-background-networking',
                        '--disable-background-timer-throttling',
                        '--disable-backgrounding-occluded-windows',
                        '--disable-breakpad',
                        '--disable-client-side-phishing-detection',
                        '--disable-component-update',
                        '--disable-default-apps',
                        '--disable-domain-reliability',
                        '--disable-features=AudioServiceOutOfProcess',
                        '--disable-hang-monitor',
                        '--disable-ipc-flooding-protection',
                        '--disable-notifications',
                        '--disable-offer-store-unmasked-wallet-cards',
                        '--disable-popup-blocking',
                        '--disable-print-preview',
                        '--disable-prompt-on-repost',
                        '--disable-renderer-backgrounding',
                        '--disable-sync',
                        '--force-color-profile=srgb',
                        '--metrics-recording-only',
                        '--safebrowsing-disable-auto-update',
                        '--enable-automation',
                        '--password-store=basic',
                        '--use-mock-keychain',
                    ],
                    ignoreHTTPSErrors: true // SSL hatalarını göz ardı et
                });
                console.log('Stealth Browser Engine Initialized.');
                return this.browser;
            } catch (error) {
                console.error('Failed to initialize Stealth Engine:', error);
                this.browser = null;
                throw error;
            } finally {
                this.isInitializing = false;
            }
        })();

        return this.initPromise;
    }

    /**
     * Hedef URL'nin kaynak kodunu ve temel başlıklarını çeker.
     * Sayfadaki tüm JS'i ve görselleri indirmeyi engelleyerek hızı artırır.
     * @param {string} url - Hedef URL
     * @returns {Promise<Object>}
     */
    async fetchPassiveData(url) {
        await this.semaphore.acquire(); // Kilit al, limiti aşarsak bekle
        let browser = await this.init();
        let page = null;
        try {
            page = await browser.newPage();

            // İstekleri optimize et (görsel, font vb. yükleme)
            await page.setRequestInterception(true);
            page.on('request', (req) => {
                const resourceType = req.resourceType();
                if (['image', 'stylesheet', 'font', 'media'].includes(resourceType)) {
                    req.abort();
                } else {
                    req.continue();
                }
            });

            // Gerçekçi viewport ayarla
            await page.setViewport({ width: 1920, height: 1080 });

            // Sadece DOM'un yüklenmesini bekle, timeout'u 15sn'ye düşür (Performans)
            const response = await page.goto(url, { waitUntil: 'domcontentloaded', timeout: 15000 });
            
            const html = await page.content();
            const headers = response.headers();
            const status = response.status();

            return {
                url,
                status,
                headers,
                htmlLength: html.length,
                html: html // Regex için gerekli
            };
        } catch (error) {
            console.error(`Stealth Engine Error fetching ${url}:`, error.message);
            throw error; // Yakalayıcıya at
        } finally {
            if (page) {
                // Hafıza sızıntısını önlemek için sayfayı kapat
                await page.close().catch(e => console.error("Page close error:", e));
            }
            this.semaphore.release(); // Kilidi serbest bırak, sıradakini al
        }
    }

    /**
     * Motoru güvenli şekilde kapatır
     */
    async close() {
        if (this.browser) {
            await this.browser.close();
            this.browser = null;
            console.log('Stealth Browser Engine Closed.');
        }
    }
}

// Singleton örneği dışa aktar
const stealthEngineInstance = new StealthEngine();
module.exports = stealthEngineInstance;
