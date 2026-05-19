const murmurhash = require('murmurhash3js');
const { executeBatch } = require('../core/errorHandler');
const stealthEngine = require('../core/stealthEngine');

const fetchWithStealth = async (options) => {
    const { gotScraping } = await import('got-scraping');
    return gotScraping(options);
};

/**
 * Web Application Intelligence Module - Pasif Bilgi Toplama
 * 20 Özelliği barındırır.
 */

// --- Helper Functions ---
const getShodanFaviconHash = (buffer) => {
    let b64 = buffer.toString('base64');
    let chunked = '';
    for (let i = 0; i < b64.length; i += 76) {
        chunked += b64.slice(i, i + 76) + '\n';
    }
    let hash = murmurhash.x86.hash32(chunked, 0);
    return hash | 0; 
};

// --- HTTP Request Functions (WAF Bypassing with got-scraping) ---
const fetchFaviconHash = async (domain) => {
    try {
        const response = await fetchWithStealth({
            url: `http://${domain}/favicon.ico`,
            responseType: 'buffer',
            timeout: { request: 5000 }
        });
        const hash = getShodanFaviconHash(response.body);
        return { hash, found: true };
    } catch (e) {
        return { found: false, error: 'Favicon not found or accessible' };
    }
};

const fetchWellKnownFile = async (domain, path) => {
    try {
        const response = await fetchWithStealth({
            url: `http://${domain}${path}`,
            timeout: { request: 5000 }
        });
        return { exists: true, length: response.body.length, data: response.body.substring(0, 500) };
    } catch (e) {
        return { exists: false };
    }
};

const checkOptionsMethod = async (domain) => {
    try {
        const response = await fetchWithStealth({
            method: 'OPTIONS',
            url: `http://${domain}`,
            timeout: { request: 5000 }
        });
        const headers = response.headers;
        const allowedMethods = headers['allow'] || headers['access-control-allow-methods'] || '';
        return { 
            options_supported: true, 
            allowed_methods: allowedMethods ? allowedMethods.split(',').map(m => m.trim()) : []
        };
    } catch (e) {
        return { options_supported: false };
    }
};

// --- DOM & Header Parsing Logic ---
const parseHeaders = (headers) => {
    const getHeader = (name) => (headers[name] || headers[name.toLowerCase()] || '').toString();

    const cookies = headers['set-cookie'] || [];
    const cookieFlags = {
        secure: cookies.some(c => c.toLowerCase().includes('secure;')),
        httpOnly: cookies.some(c => c.toLowerCase().includes('httponly')),
        samesite: cookies.some(c => c.toLowerCase().includes('samesite'))
    };

    return {
        web_server: getHeader('server'),
        cors_policy: getHeader('access-control-allow-origin') || 'Not Set',
        csp: getHeader('content-security-policy') ? 'Present' : 'Not Set',
        clickjacking: getHeader('x-frame-options') || 'Not Set',
        cookie_flags: cookies.length > 0 ? cookieFlags : 'No Cookies Set',
        powered_by: getHeader('x-powered-by') || 'Not Set'
    };
};

const parseDOM = (html) => {
    const results = {
        cms: [],
        frontend_frameworks: [],
        analytics_ids: [],
        ad_networks: [],
        directory_listing: false,
        charset_lang: {},
        outdated_js: [],
        hidden_inputs: [],
        developer_comments: []
    };

    if (!html) return results;

    // 1. Strict CMS Detection
    if (/<meta[^>]+name=["']generator["'][^>]+content=["'][^"']*(WordPress|Joomla|Drupal)["']/i.test(html) || /\/wp-content\/(themes|plugins)\//i.test(html)) {
        if (/WordPress|wp-content/i.test(html)) results.cms.push('WordPress');
        if (/Joomla!/i.test(html)) results.cms.push('Joomla');
        if (/Drupal/i.test(html)) results.cms.push('Drupal');
    }
    if (/cdn\.shopify\.com/i.test(html)) results.cms.push('Shopify');
    if (/Mage\.Cookies|mage\/cookies\.js/i.test(html)) results.cms.push('Magento');

    // 2. Strict Frontend Frameworks
    if (/id=["']__next["']|_next\/static|__NEXT_DATA__/i.test(html)) results.frontend_frameworks.push('Next.js');
    else if (/data-reactroot|_reactRootContainer/i.test(html)) results.frontend_frameworks.push('React');
    
    if (/__NUXT__|_nuxt\//i.test(html)) results.frontend_frameworks.push('Nuxt.js');
    else if (/__VUE__|data-v-[a-z0-9]{8}/i.test(html)) results.frontend_frameworks.push('Vue.js');
    
    if (/ng-app|ng-controller|ng-version/i.test(html)) results.frontend_frameworks.push('Angular');

    // 3. Analytics & Ads IDs
    const gaMatch = html.match(/(UA-\d+-\d+|G-[A-Z0-9]+)/g);
    if (gaMatch) results.analytics_ids.push(...new Set(gaMatch));

    const gtmMatch = html.match(/GTM-[A-Z0-9]+/g);
    if (gtmMatch) results.analytics_ids.push(...new Set(gtmMatch));

    const adMatch = html.match(/pub-\d{10,}/g);
    if (adMatch) results.ad_networks.push(...new Set(adMatch));

    // 4. Directory Listing
    if (/<title>Index of \/|<h1>Index of/i.test(html)) {
        results.directory_listing = true;
    }

    // 5. Charset & Lang
    const langMatch = html.match(/<html[^>]*lang=["']([^"']+)["']/i);
    const charsetMatch = html.match(/<meta[^>]*charset=["']([^"']+)["']/i);
    results.charset_lang = {
        lang: langMatch ? langMatch[1] : 'Unknown',
        charset: charsetMatch ? charsetMatch[1] : 'Unknown'
    };

    // 6. Outdated/Known JS
    const jsLibs = html.match(/<script[^>]+src=["']([^"']+)["']/gi);
    if (jsLibs) {
        jsLibs.forEach(script => {
            if (/jquery/i.test(script)) {
                const ver = script.match(/jquery[-.]([0-9.]+)\.js/i);
                if (ver) results.outdated_js.push(`jQuery v${ver[1]}`);
            }
        });
    }

    // 7. Hidden Inputs
    const hiddenInputs = html.match(/<input[^>]*type=["']hidden["'][^>]*>/gi);
    if (hiddenInputs) {
        hiddenInputs.slice(0, 10).forEach(inp => {
            const nameMatch = inp.match(/name=["']([^"']+)["']/i);
            if (nameMatch && !nameMatch[1].includes('__VIEWSTATE')) {
                results.hidden_inputs.push(nameMatch[1]);
            }
        });
    }

    // 8. Developer Comments
    const comments = html.match(/<!--(?!\[if)([\s\S]*?)-->/g);
    if (comments) {
        comments.slice(0, 5).forEach(c => {
            const clean = c.replace(/<!--|-->/g, '').trim();
            if (clean.length > 5 && clean.length < 150) {
                results.developer_comments.push(clean);
            }
        });
    }

    return results;
};

// Main execution block
const analyze = async (domain) => {
    let passiveData = {};
    try {
        passiveData = await stealthEngine.fetchPassiveData(`http://${domain}`);
    } catch (e) {
        try {
            passiveData = await stealthEngine.fetchPassiveData(`https://${domain}`);
        } catch (err) {
            return { error: 'Failed to fetch base DOM & Headers', details: err.message };
        }
    }

    const html = passiveData.html || '';
    const headers = passiveData.headers || {};
    
    const headerIntel = parseHeaders(headers);
    const domIntel = parseDOM(html);

    const tasks = [
        { name: 'favicon', func: () => fetchFaviconHash(domain) },
        { name: 'robots_txt', func: () => fetchWellKnownFile(domain, '/robots.txt') },
        { name: 'sitemap_xml', func: () => fetchWellKnownFile(domain, '/sitemap.xml') },
        { name: 'security_txt', func: () => fetchWellKnownFile(domain, '/.well-known/security.txt') },
        { name: 'options_method', func: () => checkOptionsMethod(domain) }
    ];

    const asyncResults = await executeBatch(tasks);

    return {
        metadata: {
            domain,
            scannedAt: new Date().toISOString(),
            status_code: passiveData.status
        },
        security_headers: {
            web_server: headerIntel.web_server,
            powered_by: headerIntel.powered_by,
            cors_policy: headerIntel.cors_policy,
            csp: headerIntel.csp,
            clickjacking: headerIntel.clickjacking,
            cookie_flags: headerIntel.cookie_flags
        },
        technology_stack: {
            cms: domIntel.cms,
            frontend_frameworks: domIntel.frontend_frameworks,
            charset_lang: domIntel.charset_lang,
            outdated_js: domIntel.outdated_js
        },
        marketing_and_tracking: {
            analytics_ids: domIntel.analytics_ids,
            ad_networks: domIntel.ad_networks
        },
        source_code_leaks: {
            hidden_inputs: domIntel.hidden_inputs,
            developer_comments: domIntel.developer_comments,
            directory_listing: domIntel.directory_listing
        },
        passive_endpoints: {
            favicon_hash: asyncResults.favicon.data,
            robots_txt: asyncResults.robots_txt.data,
            sitemap_xml: asyncResults.sitemap_xml.data,
            security_txt: asyncResults.security_txt.data,
            options_method: asyncResults.options_method.data
        }
    };
};

module.exports = {
    analyze
};
