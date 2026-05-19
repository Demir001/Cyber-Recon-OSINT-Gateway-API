const dns = require('dns').promises;
const axios = require('axios');
const { executeBatch } = require('../core/errorHandler');
const stealthEngine = require('../core/stealthEngine');

/**
 * Network Topology Module - Pasif Bilgi Toplama
 * 15 Özelliği barındırır.
 */

// Helper to get main IP
const resolveMainIp = async (domain) => {
    try {
        const records = await dns.resolve(domain, 'A');
        return records[0]; // İlk IP'yi kullan
    } catch (e) {
        throw new Error(`DNS Resolution failed for ${domain}: ${e.message}`);
    }
};

const getGeoAndAsn = async (ip) => {
    try {
        const response = await axios.get(`http://ip-api.com/json/${ip}`, { timeout: 5000 });
        if (response.data.status === 'success') {
            return {
                country: response.data.country,
                city: response.data.city,
                isp: response.data.isp,
                org: response.data.org,
                asn: response.data.as, // e.g., "AS13335 Cloudflare, Inc."
                lat: response.data.lat,
                lon: response.data.lon,
                hosting: response.data.hosting || false
            };
        }
        return null;
    } catch (e) {
        return { error: 'Geolocation fetch failed' };
    }
};

const getBgpView = async (ip) => {
    try {
        const response = await axios.get(`https://api.bgpview.io/ip/${ip}`, { timeout: 8000 });
        if (response.data.status === 'ok') {
            const data = response.data.data;
            return {
                prefixes: data.prefixes.map(p => ({
                    prefix: p.prefix,
                    asn: p.asn.asn,
                    name: p.asn.name,
                    description: p.asn.description
                }))
            };
        }
        return null;
    } catch (e) {
        return { error: 'BGP View fetch failed' };
    }
};

const getShodanInternetDb = async (ip) => {
    try {
        const response = await axios.get(`https://internetdb.shodan.io/${ip}`, { timeout: 8000 });
        return {
            open_ports: response.data.ports || [],
            cpes: response.data.cpes || [],
            hostnames: response.data.hostnames || [],
            tags: response.data.tags || [],
            vulns: response.data.vulns || [] // CVEs if available
        };
    } catch (e) {
        if (e.response && e.response.status === 404) {
            return { message: 'No data in Shodan InternetDB for this IP' };
        }
        return { error: 'Shodan fetch failed' };
    }
};

const getReverseIp = async (ip) => {
    try {
        const response = await axios.get(`https://api.hackertarget.com/reverseiplookup/?q=${ip}`, { timeout: 10000 });
        const lines = response.data.split('\n').filter(Boolean);
        
        if (lines[0] && lines[0].includes('API count exceeded')) {
            return { error: 'HackerTarget free limit exceeded' };
        }
        
        if (lines[0] && lines[0].includes('No records')) {
            return { domains: [] };
        }

        return { domains: lines.slice(0, 100) }; // İlk 100'ü al
    } catch (e) {
        return { error: 'Reverse IP fetch failed' };
    }
};

const getTraceroute = async (ip) => {
    try {
        // HackerTarget MTR endpoint
        const response = await axios.get(`https://api.hackertarget.com/mtr/?q=${ip}`, { timeout: 15000 });
        if (response.data && response.data.includes('API count exceeded')) {
            return { error: 'HackerTarget free limit exceeded' };
        }
        return { raw_traceroute: response.data };
    } catch (e) {
        return { error: 'Traceroute fetch failed' };
    }
};

const checkTorNode = async (ip) => {
    try {
        const response = await axios.get('https://check.torproject.org/torbulkexitlist', { timeout: 10000 });
        const isTor = response.data.includes(ip);
        return { is_tor_exit: isTor };
    } catch (e) {
        return { error: 'Tor list fetch failed' };
    }
};

const detectWafAndCdn = async (domain, geoData) => {
    let wafName = null;
    let confidence = 'Low';
    let headers = {};

    try {
        // Stealth engine ile sadece HTTP istek atıp headleri alıyoruz (Pasif)
        const passiveData = await stealthEngine.fetchPassiveData(`http://${domain}`);
        headers = passiveData.headers || {};
        
        const server = (headers['server'] || '').toLowerCase();
        const xPoweredBy = (headers['x-powered-by'] || '').toLowerCase();

        // 1. Header tabanlı imzalar
        if (server.includes('cloudflare') || headers['cf-ray']) {
            wafName = 'Cloudflare';
            confidence = 'High';
        } else if (server.includes('akamai')) {
            wafName = 'Akamai';
            confidence = 'High';
        } else if (server.includes('sucuri')) {
            wafName = 'Sucuri';
            confidence = 'High';
        } else if (server.includes('incapsula') || headers['x-cdn'] === 'Incapsula') {
            wafName = 'Imperva Incapsula';
            confidence = 'High';
        } else if (headers['x-amz-cf-id'] || server.includes('cloudfront')) {
            wafName = 'AWS CloudFront/WAF';
            confidence = 'High';
        }

        // 2. ASN / ISP tabanlı imzalar (Header gizlenmişse)
        if (!wafName && geoData && geoData.isp) {
            const isp = geoData.isp.toLowerCase();
            if (isp.includes('cloudflare')) { wafName = 'Cloudflare'; confidence = 'Medium'; }
            else if (isp.includes('akamai')) { wafName = 'Akamai'; confidence = 'Medium'; }
            else if (isp.includes('fastly')) { wafName = 'Fastly'; confidence = 'Medium'; }
            else if (isp.includes('amazon')) { wafName = 'AWS'; confidence = 'Low'; }
        }

        return {
            detected: !!wafName,
            provider: wafName || 'Unknown/None',
            confidence,
            analyzed_headers: headers
        };
    } catch (e) {
        return { error: `WAF Detection failed: ${e.message}` };
    }
};

// Main execution block
const analyze = async (domain) => {
    let targetIp;
    try {
        targetIp = await resolveMainIp(domain);
    } catch (e) {
        return { error: 'Could not resolve domain to IP', details: e.message };
    }

    // IP'ye bağlı verileri güvenli şekilde topla
    const tasks = [
        { name: 'geolocation', func: () => getGeoAndAsn(targetIp) },
        { name: 'bgp', func: () => getBgpView(targetIp) },
        { name: 'shodan_internetdb', func: () => getShodanInternetDb(targetIp) },
        { name: 'reverse_ip', func: () => getReverseIp(targetIp) },
        { name: 'traceroute', func: () => getTraceroute(targetIp) },
        { name: 'tor_check', func: () => checkTorNode(targetIp) }
    ];

    const results = await executeBatch(tasks);

    // WAF tespiti için geo verisini de kullan
    const geoData = results.geolocation.data;
    const wafResult = await executeBatch([
        { name: 'waf_cdn', func: () => detectWafAndCdn(domain, geoData) }
    ]);

    // Tor dışındaki olası Proxy durumunu da GeoData üzerinden kontrol et
    const isProxy = geoData && (geoData.hosting === true || (geoData.org && geoData.org.toLowerCase().includes('proxy')));

    return {
        metadata: {
            domain,
            primary_ip: targetIp,
            scannedAt: new Date().toISOString()
        },
        routing_and_location: {
            geolocation: results.geolocation.data,
            bgp: results.bgp.data
        },
        waf_cdn_detection: wafResult.waf_cdn.data,
        passive_port_scan: results.shodan_internetdb.data, // Port, Banner, CVE from Shodan
        hosting_neighbors: results.reverse_ip.data,
        latency_and_path: results.traceroute.data,
        threat_intel: {
            tor_exit_node: results.tor_check.data ? results.tor_check.data.is_tor_exit : null,
            potential_proxy_vpn: !!isProxy
        }
    };
};

module.exports = {
    analyze
};
