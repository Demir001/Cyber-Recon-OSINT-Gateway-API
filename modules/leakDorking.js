const fetchWithStealth = async (options) => { const { gotScraping } = await import('got-scraping'); return gotScraping(options); };
const { executeBatch } = require('../core/errorHandler');

/**
 * Leak Dorking & Cloud Intel Module - Pasif Bilgi Toplama
 * 10 Özelliği barındırır.
 */

// --- Cloud Storage Discovery ---
const checkCloudBuckets = async (domain) => {
    const baseName = domain.split('.')[0];
    
    const mutations = [
        baseName,
        `${baseName}-dev`,
        `${baseName}-prod`,
        `${baseName}-staging`,
        `${baseName}-assets`,
        `${baseName}-public`,
        `${baseName}-media`
    ];

    const results = {
        aws_s3: [],
        gcp_storage: [],
        azure_blob: []
    };

    const checkEndpoint = async (url, bucketName, provider) => {
        try {
            const response = await fetchWithStealth({ method: 'HEAD', url, timeout: { request: 3000 } });
            if (response.statusCode === 200) {
                return { bucket: bucketName, status: 'Public/Open', url };
            }
        } catch (e) {
            if (e.response && (e.response.statusCode === 403 || e.response.statusCode === 401)) {
                return { bucket: bucketName, status: 'Exists/Private', url };
            }
        }
        return null;
    };

    const tasks = [];
    mutations.forEach(bucket => {
        tasks.push(checkEndpoint(`https://${bucket}.s3.amazonaws.com`, bucket, 'aws').then(res => { if(res) results.aws_s3.push(res); }));
        tasks.push(checkEndpoint(`https://storage.googleapis.com/${bucket}/`, bucket, 'gcp').then(res => { if(res) results.gcp_storage.push(res); }));
        tasks.push(checkEndpoint(`https://${bucket}.blob.core.windows.net/`, bucket, 'azure').then(res => { if(res) results.azure_blob.push(res); }));
    });

    await Promise.allSettled(tasks);

    return results;
};

// --- Critical File Exposures ---
const checkFileExposure = async (domain) => {
    const exposures = {
        git_exposed: false,
        env_exposed: false,
        details: []
    };

    const checkUrl = async (url, type) => {
        try {
            const response = await fetchWithStealth({ 
                url,
                timeout: { request: 5000 },
                throwHttpErrors: false // We want to inspect response even if it's 404
            });

            if (response.statusCode === 200) {
                const data = response.body.toString();
                
                if (type === 'git' && data.startsWith('ref: refs/')) {
                    exposures.git_exposed = true;
                    exposures.details.push(`Git directory exposed at ${url}`);
                } else if (type === 'env' && (data.includes('DB_') || data.includes('SECRET') || data.includes('APP_KEY'))) {
                    exposures.env_exposed = true;
                    exposures.details.push(`.env file exposed at ${url}`);
                }
            }
        } catch (e) {
            // Yoksa veya 403 ise sorun yok
        }
    };

    await Promise.allSettled([
        checkUrl(`http://${domain}/.git/HEAD`, 'git'),
        checkUrl(`https://${domain}/.git/HEAD`, 'git'),
        checkUrl(`http://${domain}/.env`, 'env'),
        checkUrl(`https://${domain}/.env`, 'env')
    ]);

    return exposures;
};

// --- NPM Package Search ---
const searchNpmPackages = async (domain) => {
    try {
        const response = await fetchWithStealth({ url: `https://registry.npmjs.org/-/v1/search?text=${domain}&size=10`, timeout: { request: 8000 } });
        const data = JSON.parse(response.body);
        if (data && data.objects) {
            return data.objects.map(obj => ({
                name: obj.package.name,
                version: obj.package.version,
                description: obj.package.description,
                publisher: obj.package.publisher.username,
                link: obj.package.links.npm
            }));
        }
        return [];
    } catch (e) {
        return { error: 'Failed to search NPM registry' };
    }
};

// --- Dork Generators ---
const generateDorks = (domain) => {
    const encodedDomain = encodeURIComponent(`"${domain}"`);
    return {
        github: [
            { purpose: "Passwords & Secrets", url: `https://github.com/search?q=${encodedDomain}+password+OR+secret+OR+token&type=code` },
            { purpose: "API Keys", url: `https://github.com/search?q=${encodedDomain}+"api_key"+OR+"apikey"&type=code` },
            { purpose: "Database Credentials", url: `https://github.com/search?q=${encodedDomain}+DB_PASSWORD+OR+DB_USERNAME&type=code` }
        ],
        pastebin: [
            { purpose: "General Mentions", url: `https://www.google.com/search?q=site:pastebin.com+${encodedDomain}` },
            { purpose: "Leaked Credentials", url: `https://www.google.com/search?q=site:pastebin.com+${encodedDomain}+password+OR+admin` }
        ],
        stack_overflow: [
            { purpose: "Developer Leaks/Mentions", url: `https://www.google.com/search?q=site:stackoverflow.com+${encodedDomain}` }
        ],
        trello_jira: [
            { purpose: "Open Trello Boards", url: `https://www.google.com/search?q=site:trello.com+${encodedDomain}` },
            { purpose: "Open Jira Tickets", url: `https://www.google.com/search?q=site:atlassian.net+${encodedDomain}` }
        ]
    };
};

// Main execution block
const analyze = async (domain) => {
    const tasks = [
        { name: 'cloud_buckets', func: () => checkCloudBuckets(domain) },
        { name: 'file_exposures', func: () => checkFileExposure(domain) },
        { name: 'npm_packages', func: () => searchNpmPackages(domain) }
    ];

    const results = await executeBatch(tasks);

    const dorks = generateDorks(domain);

    return {
        metadata: {
            domain,
            scannedAt: new Date().toISOString()
        },
        cloud_storage_leaks: results.cloud_buckets.data || {},
        critical_file_exposures: results.file_exposures.data || {},
        public_code_repositories: {
            npm_registry: results.npm_packages.data || []
        },
        osint_dorks: dorks
    };
};

module.exports = {
    analyze
};
