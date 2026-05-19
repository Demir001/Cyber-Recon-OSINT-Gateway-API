const dns = require('dns').promises;
const axios = require('axios');
const whois = require('whois-json');
const { executeBatch } = require('../core/errorHandler');
const crypto = require('crypto');

/**
 * DNS Recon Module - Pasif Bilgi Toplama
 * 20 Özelliği barındırır.
 */

// Helper: resolve safe
const resolveSafe = async (domain, rrtype) => {
    try {
        return await dns.resolve(domain, rrtype);
    } catch (e) {
        return [];
    }
};

const getStandardRecords = async (domain) => {
    const [A, AAAA, MX, TXT, CNAME, NS, SOA, PTR, SRV, CAA] = await Promise.all([
        resolveSafe(domain, 'A'),
        resolveSafe(domain, 'AAAA'),
        resolveSafe(domain, 'MX'),
        resolveSafe(domain, 'TXT'),
        resolveSafe(domain, 'CNAME'),
        resolveSafe(domain, 'NS'),
        resolveSafe(domain, 'SOA'),
        resolveSafe(domain, 'PTR').catch(() => []), // PTR often fails
        resolveSafe(domain, 'SRV'),
        resolveSafe(domain, 'CAA')
    ]);

    // Parse TXT for SPF and DMARC
    const txtRecords = TXT.map(t => t.join(''));
    const spf = txtRecords.filter(t => t.toLowerCase().includes('v=spf1'));
    const dmarc = txtRecords.filter(t => t.toLowerCase().includes('v=dmarc1'));

    return {
        A,
        AAAA,
        MX,
        TXT: txtRecords,
        SPF: spf.length > 0 ? spf : null,
        DMARC: dmarc.length > 0 ? dmarc : null,
        CNAME,
        NS,
        SOA,
        PTR,
        SRV,
        CAA
    };
};

const checkDnssec = async (domain) => {
    try {
        // Use Google DoH API to check DNSSEC (DO flag)
        const response = await axios.get(`https://dns.google/resolve?name=${domain}&type=DNSKEY&do=1`, { timeout: 5000 });
        const data = response.data;
        if (data && data.Answer && data.Answer.length > 0) {
            return { enabled: true, keys: data.Answer };
        }
        return { enabled: false };
    } catch (e) {
        return { enabled: false, error: e.message };
    }
};

const checkWildcard = async (domain) => {
    try {
        const randomStr = crypto.randomBytes(8).toString('hex');
        const wildcardDomain = `${randomStr}.${domain}`;
        const records = await dns.resolve(wildcardDomain, 'A');
        return { isWildcard: records.length > 0, resolvedTo: records };
    } catch (e) {
        return { isWildcard: false };
    }
};

const getCrtShSubdomains = async (domain) => {
    try {
        const response = await axios.get(`https://crt.sh/?q=%.${domain}&output=json`, { timeout: 15000 });
        if (Array.isArray(response.data)) {
            const subs = response.data.map(item => item.name_value.toLowerCase());
            // Clean up and deduplicate (split by newline since some certs have multiple SANs in one field)
            let allSubs = [];
            subs.forEach(s => {
                s.split('\n').forEach(sub => allSubs.push(sub.replace(/^\*\./, '')));
            });
            return [...new Set(allSubs)].filter(s => s.endsWith(domain));
        }
        return [];
    } catch (e) {
        // crt.sh can be very slow or timeout
        return [];
    }
};

const getOtxSubdomains = async (domain) => {
    try {
        const response = await axios.get(`https://otx.alienvault.com/api/v1/indicators/domain/${domain}/passive_dns`, { timeout: 10000 });
        if (response.data && response.data.passive_dns) {
            const subs = response.data.passive_dns.map(item => item.hostname.toLowerCase());
            return [...new Set(subs)].filter(s => s.endsWith(domain) && s !== domain);
        }
        return [];
    } catch (e) {
        return [];
    }
};

const getHackerTargetSubdomains = async (domain) => {
    try {
        const response = await axios.get(`https://api.hackertarget.com/hostsearch/?q=${domain}`, { timeout: 10000 });
        const lines = response.data.split('\n');
        const subs = lines.map(line => line.split(',')[0].toLowerCase()).filter(Boolean);
        return [...new Set(subs)].filter(s => s.endsWith(domain));
    } catch (e) {
        return []; // Free API limit reached or timeout
    }
};

const checkDanglingCname = async (domain) => {
    try {
        const cnames = await resolveSafe(domain, 'CNAME');
        const risks = [];
        
        for (const target of cnames) {
            try {
                await dns.resolve(target, 'A');
            } catch (err) {
                if (err.code === 'ENOTFOUND' || err.code === 'NXDOMAIN') {
                    risks.push({
                        cname: target,
                        status: 'NXDOMAIN',
                        risk: 'High (Potential Subdomain Takeover)'
                    });
                }
            }
        }
        return { cnames_checked: cnames.length, risks };
    } catch (e) {
        return { error: e.message };
    }
};

const parseWhois = async (domain) => {
    try {
        const results = await whois(domain);
        
        // Privacy Check
        const rawString = JSON.stringify(results).toLowerCase();
        const privacyKeywords = ['privacy', 'proxy', 'redacted', 'statutory masking', 'protected', 'whoisguard', 'withheld'];
        const isPrivate = privacyKeywords.some(kw => rawString.includes(kw));

        // Registrar Extraction
        const registrar = results.registrar || results.Registrar || 'Unknown';
        const creationDate = results.creationDate || results.CreationDate || null;
        const expirationDate = results.registrarRegistrationExpirationDate || results.RegistryExpiryDate || null;

        return {
            registrar,
            creationDate,
            expirationDate,
            isPrivacyProtected: isPrivate,
            raw: results
        };
    } catch (e) {
        return { error: e.message };
    }
};

// Main execution block
const analyze = async (domain) => {
    // We run them using the error handler to ensure one failing API doesn't kill the whole response
    const tasks = [
        { name: 'standardRecords', func: () => getStandardRecords(domain) },
        { name: 'dnssec', func: () => checkDnssec(domain) },
        { name: 'wildcard', func: () => checkWildcard(domain) },
        { name: 'subdomains_crtsh', func: () => getCrtShSubdomains(domain) },
        { name: 'subdomains_otx', func: () => getOtxSubdomains(domain) },
        { name: 'subdomains_hackertarget', func: () => getHackerTargetSubdomains(domain) },
        { name: 'danglingCname', func: () => checkDanglingCname(domain) },
        { name: 'whois', func: () => parseWhois(domain) }
    ];

    const results = await executeBatch(tasks);
    
    // Process and merge subdomains
    const allSubs = [
        ...(results.subdomains_crtsh.data || []),
        ...(results.subdomains_otx.data || []),
        ...(results.subdomains_hackertarget.data || [])
    ];
    const uniqueSubs = [...new Set(allSubs)];

    return {
        metadata: {
            domain,
            scannedAt: new Date().toISOString()
        },
        records: results.standardRecords.data,
        dnssec: results.dnssec.data,
        wildcard: results.wildcard.data,
        dangling_cname_risk: results.danglingCname.data,
        whois: results.whois.data,
        subdomain_enum: {
            total_unique: uniqueSubs.length,
            sources: {
                crtsh: (results.subdomains_crtsh.data || []).length,
                otx: (results.subdomains_otx.data || []).length,
                hackertarget: (results.subdomains_hackertarget.data || []).length
            },
            subdomains: uniqueSubs
        }
    };
};

module.exports = {
    analyze
};
