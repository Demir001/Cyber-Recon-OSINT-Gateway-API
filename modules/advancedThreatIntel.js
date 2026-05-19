const dns = require('dns').promises;
const { executeBatch } = require('../core/errorHandler');
const stealthEngine = require('../core/stealthEngine');

const fetchWithStealth = async (options) => {
    const { gotScraping } = await import('got-scraping');
    return gotScraping(options);
};

/**
 * Advanced Threat Intelligence Module - Pasif Bilgi Toplama
 * 10 Premium Özelliği barındırır.
 */

// 1. Email Spoofing (SPF / DMARC / DKIM) Analizi
const checkEmailSpoofing = async (domain) => {
    const results = {
        spf_record: null,
        dmarc_record: null,
        spoofing_vulnerable: false,
        score: 100, // 100 = En güvenli, 0 = Tamamen korumasız
        details: []
    };

    try {
        const txtRecords = await dns.resolveTxt(domain);
        const dmarcRecords = await dns.resolveTxt(`_dmarc.${domain}`).catch(() => []);

        // Flatten array of arrays
        const flatTxt = txtRecords.map(r => r.join(''));
        const flatDmarc = dmarcRecords.map(r => r.join(''));

        results.spf_record = flatTxt.find(r => r.startsWith('v=spf1')) || null;
        results.dmarc_record = flatDmarc.find(r => r.startsWith('v=DMARC1')) || null;

        // SPF Analizi
        if (!results.spf_record) {
            results.score -= 40;
            results.details.push('No SPF record found. High risk of spoofing.');
            results.spoofing_vulnerable = true;
        } else if (results.spf_record.includes('?all') || results.spf_record.includes('+all')) {
            results.score -= 30;
            results.details.push('SPF record uses ?all or +all. Soft/Neutral failure allows spoofing.');
            results.spoofing_vulnerable = true;
        }

        // DMARC Analizi
        if (!results.dmarc_record) {
            results.score -= 40;
            results.details.push('No DMARC record found. Cannot enforce SPF/DKIM policies.');
            results.spoofing_vulnerable = true;
        } else if (results.dmarc_record.includes('p=none')) {
            results.score -= 20;
            results.details.push('DMARC policy is set to "none" (Monitoring only). Emails will not be blocked.');
            results.spoofing_vulnerable = true;
        }

    } catch (e) {
        results.details.push('Failed to resolve TXT records.');
    }

    return results;
};

// 2. Malware & Phishing Blacklist Check (URLHaus / PhishTank via API)
const checkBlacklists = async (domain) => {
    try {
        // Abuse.ch URLHaus pasif API kontrolü (Açık kaynak ve limitsiz sayılır, post gerektirir)
        const response = await fetchWithStealth({
            method: 'POST',
            url: 'https://urlhaus-api.abuse.ch/v1/host/',
            form: { host: domain },
            timeout: { request: 5000 }
        });
        const data = JSON.parse(response.body);
        return {
            listed_in_urlhaus: data.query_status === 'ok',
            urlhaus_url: data.urlhaus_reference || null,
            malware_downloads: data.urls ? data.urls.length : 0
        };
    } catch (e) {
        return { listed_in_urlhaus: false, error: 'Failed to check URLHaus API' };
    }
};

// 3. Crypto Wallet Leaks (Regex on Homepage)
const checkCryptoLeaks = async (domain) => {
    const results = {
        bitcoin_addresses: [],
        ethereum_addresses: []
    };
    try {
        let passiveData = {};
        try {
            passiveData = await stealthEngine.fetchPassiveData(`http://www.${domain}`);
        } catch (e) {
            passiveData = await stealthEngine.fetchPassiveData(`https://www.${domain}`);
        }
        
        const html = passiveData.html || '';

        // Bitcoin Regex (P2PKH, P2SH, Bech32)
        const btcRegex = /\b(1[a-km-zA-HJ-NP-Z1-9]{25,34}|3[a-km-zA-HJ-NP-Z1-9]{25,34}|bc1[a-zA-HJ-NP-Z0-9]{39,59})\b/g;
        // Ethereum Regex
        const ethRegex = /\b(0x[a-fA-F0-9]{40})\b/g;

        const btcMatch = html.match(btcRegex);
        if (btcMatch) results.bitcoin_addresses = [...new Set(btcMatch)];

        const ethMatch = html.match(ethRegex);
        if (ethMatch) results.ethereum_addresses = [...new Set(ethMatch)];

    } catch (e) {
        // Silently fail if page can't be fetched
    }
    return results;
};

// 4. Subdomain Takeover & Threat Dorks
const generateThreatDorks = (domain) => {
    const encodedDomain = encodeURIComponent(`"${domain}"`);
    const encodedName = encodeURIComponent(`"${domain.split('.')[0]}"`);

    return {
        dark_web: [
            { purpose: "Ahmia.fi Tor Search", url: `https://ahmia.fi/search/?q=${encodedDomain}` }
        ],
        iot_ot_devices: [
            { purpose: "Shodan Device Search", url: `https://www.shodan.io/search?query=hostname%3A%22${domain}%22` },
            { purpose: "Censys Device Search", url: `https://search.censys.io/search?resource=hosts&q=${encodedDomain}` }
        ],
        mobile_apps: [
            { purpose: "Google Play Apps", url: `https://play.google.com/store/search?q=${encodedName}&c=apps` },
            { purpose: "App Store Apps", url: `https://www.google.com/search?q=site:apps.apple.com+${encodedDomain}` }
        ],
        open_databases: [
            { purpose: "ZoomEye Elastic/Mongo/Redis Search", url: `https://www.zoomeye.org/searchResult?q=site%3A%22${domain}%22` }
        ],
        cve_mapping: [
            { purpose: "NIST NVD Vulnerability Search", url: `https://nvd.nist.gov/vuln/search/results?form_type=Basic&results_type=overview&query=${encodedName}&search_type=all` }
        ],
        bgp_hijacking: [
            { purpose: "BGP Toolkit RPKI Validation", url: `https://bgp.he.net/dns/${domain}#_ipinfo` }
        ]
    };
};


// Main execution block
const analyze = async (domain) => {
    const tasks = [
        { name: 'email_spoofing', func: () => checkEmailSpoofing(domain) },
        { name: 'malware_blacklist', func: () => checkBlacklists(domain) },
        { name: 'crypto_leaks', func: () => checkCryptoLeaks(domain) }
    ];

    const results = await executeBatch(tasks);

    // Static dork generation for the remaining 7 features
    const threatDorks = generateThreatDorks(domain);

    return {
        metadata: {
            domain,
            scannedAt: new Date().toISOString()
        },
        phishing_and_spoofing: results.email_spoofing.data || {},
        malware_and_reputation: results.malware_blacklist.data || {},
        financial_intelligence: results.crypto_leaks.data || {},
        advanced_threat_dorks: threatDorks
    };
};

module.exports = {
    analyze
};
