const axios = require('axios');
const { executeBatch } = require('../core/errorHandler');

/**
 * Archive & Historical Recon Module - Pasif Bilgi Toplama
 * 10 Özelliği barındırır.
 */

// --- Wayback Machine CDX API Fetching ---
const fetchCdxData = async (domain) => {
    try {
        // limit=5000: Performans için maksimum 5000 sonuç. fl=urlkey,timestamp,original,mimetype,statuscode
        const response = await axios.get(`http://web.archive.org/cdx/search/cdx?url=*.${domain}/*&output=json&fl=original,statuscode,mimetype,timestamp&limit=5000`, { 
            timeout: 20000 // CDX can be slow
        });

        // Response is an array of arrays: [["original", "statuscode", "mimetype", "timestamp"], ["http...", "200", ...]]
        const rawData = response.data;
        if (!Array.isArray(rawData) || rawData.length <= 1) {
            return { raw_urls: [] };
        }

        const urls = [];
        // Skip header row (index 0)
        for (let i = 1; i < rawData.length; i++) {
            urls.push({
                url: rawData[i][0],
                status: rawData[i][1],
                mime: rawData[i][2],
                timestamp: rawData[i][3]
            });
        }
        return { raw_urls: urls };
    } catch (e) {
        return { raw_urls: [], error: 'CDX API Timeout or Failed' };
    }
};

// --- Parsers (Synchronous logic based on CDX Data) ---
const parseCdxData = (cdxData) => {
    const urls = cdxData.raw_urls || [];
    const uniqueUrls = new Set();
    
    const results = {
        total_archived_urls: urls.length,
        old_api_endpoints: new Set(),
        sensitive_documents: new Set(),
        server_errors_5xx: new Set(),
        redirect_map: new Set(),
        abandoned_pages: new Set()
    };

    urls.forEach(item => {
        if (!item.url) return;
        const urlLower = item.url.toLowerCase();
        
        // De-duplicate for general counting
        uniqueUrls.add(item.url);

        // 1. API Endpoints
        if (urlLower.includes('/api/') || urlLower.includes('/v1/') || urlLower.includes('/v2/') || urlLower.includes('/graphql') || urlLower.includes('/rest/')) {
            results.old_api_endpoints.add(item.url);
        }

        // 2. Sensitive Documents
        if (/\.(pdf|docx|xlsx|sql|bak|zip|tar\.gz|env|config)$/.test(urlLower)) {
            results.sensitive_documents.add(item.url);
        }

        // 3. 5xx Server Errors
        if (item.status && item.status.startsWith('50')) {
            results.server_errors_5xx.add(`${item.url} (Status: ${item.status})`);
        }

        // 4. Redirect Map (301/302)
        if (item.status === '301' || item.status === '302') {
            results.redirect_map.add(`${item.url} -> Redirected in ${item.timestamp}`);
        }

        // 5. Abandoned / Test Pages
        if (urlLower.includes('test') || urlLower.includes('old') || urlLower.includes('backup') || urlLower.includes('staging') || urlLower.includes('dev')) {
            results.abandoned_pages.add(item.url);
        }
    });

    return {
        total_unique_urls: uniqueUrls.size,
        old_api_endpoints: Array.from(results.old_api_endpoints).slice(0, 50),
        sensitive_documents: Array.from(results.sensitive_documents).slice(0, 50),
        server_errors_5xx: Array.from(results.server_errors_5xx).slice(0, 50),
        redirect_map: Array.from(results.redirect_map).slice(0, 50),
        abandoned_pages: Array.from(results.abandoned_pages).slice(0, 50)
    };
};

// --- Earliest Robots.txt ---
const getOldestRobots = async (domain) => {
    try {
        const response = await axios.get(`http://archive.org/wayback/available?url=${domain}/robots.txt&timestamp=19900101`, { timeout: 8000 });
        if (response.data && response.data.archived_snapshots && response.data.archived_snapshots.closest) {
            return {
                found: true,
                timestamp: response.data.archived_snapshots.closest.timestamp,
                archive_url: response.data.archived_snapshots.closest.url
            };
        }
        return { found: false };
    } catch (e) {
        return { found: false, error: 'Availability API failed' };
    }
};

// --- Common Crawl & Alternatives ---
const checkCommonCrawl = async (domain) => {
    try {
        // Using the 2024-10 index as an example endpoint to just verify existence in the ecosystem
        // Actually, CC index API requires exact URL matching. We'll do a quick check on the main domain.
        const response = await axios.get(`https://index.commoncrawl.org/CC-MAIN-2024-10-index?url=${domain}/*&output=json&limit=1`, { timeout: 10000 });
        return { in_common_crawl: response.data.length > 10 }; // If we get data back
    } catch (e) {
        return { in_common_crawl: false, message: 'Not found or timeout' };
    }
};

const generateArchiveIsDork = (domain) => {
    return `https://archive.is/*.${domain}`;
};

// --- Old Emails from First Snapshot ---
const scrapeOldEmails = async (domain) => {
    try {
        // Find the oldest snapshot of the main page
        const available = await axios.get(`http://archive.org/wayback/available?url=${domain}&timestamp=19900101`, { timeout: 8000 });
        if (available.data && available.data.archived_snapshots && available.data.archived_snapshots.closest) {
            const archiveUrl = available.data.archived_snapshots.closest.url;
            
            // Fetch the HTML of the oldest snapshot
            const htmlRes = await axios.get(archiveUrl, { timeout: 15000 });
            const html = htmlRes.data.toString();
            
            // Regex for emails
            const emailRegex = /([a-zA-Z0-9._-]+@[a-zA-Z0-9._-]+\.[a-zA-Z0-9_-]+)/gi;
            const matches = html.match(emailRegex) || [];
            
            // Clean up false positives usually found in JS
            const validEmails = matches.filter(e => !e.includes('.png') && !e.includes('.jpg') && !e.includes('sentry.io') && e.length < 50);
            
            return {
                snapshot_date: available.data.archived_snapshots.closest.timestamp,
                snapshot_url: archiveUrl,
                leaked_emails: [...new Set(validEmails)]
            };
        }
        return { error: 'No snapshots available' };
    } catch (e) {
        return { error: 'Failed to scrape old emails' };
    }
};

// Main execution block
const analyze = async (domain) => {
    // 1. Fetch raw CDX data first
    const cdxTask = await executeBatch([
        { name: 'cdx', func: () => fetchCdxData(domain) }
    ]);
    
    const rawCdxData = cdxTask.cdx.data || { raw_urls: [] };
    
    // 2. Parse CDX data synchronously
    const parsedCdx = parseCdxData(rawCdxData);

    // 3. Run other independent async historical tasks
    const tasks = [
        { name: 'oldest_robots', func: () => getOldestRobots(domain) },
        { name: 'common_crawl', func: () => checkCommonCrawl(domain) },
        { name: 'old_emails', func: () => scrapeOldEmails(domain) }
    ];

    const results = await executeBatch(tasks);

    return {
        metadata: {
            domain,
            scannedAt: new Date().toISOString()
        },
        cdx_summary: {
            total_raw_urls_fetched: rawCdxData.raw_urls ? rawCdxData.raw_urls.length : 0,
            total_unique_urls: parsedCdx.total_unique_urls
        },
        historical_endpoints: {
            old_api_endpoints: parsedCdx.old_api_endpoints,
            abandoned_pages: parsedCdx.abandoned_pages
        },
        leaked_documents: parsedCdx.sensitive_documents,
        architecture_history: {
            server_errors_5xx: parsedCdx.server_errors_5xx,
            redirect_map: parsedCdx.redirect_map,
            oldest_robots_txt: results.oldest_robots.data || {}
        },
        alternative_archives: {
            in_common_crawl: results.common_crawl.data ? results.common_crawl.data.in_common_crawl : false,
            archive_is_dork: generateArchiveIsDork(domain)
        },
        first_snapshot_leaks: results.old_emails.data || {}
    };
};

module.exports = {
    analyze
};
