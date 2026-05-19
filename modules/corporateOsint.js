const fetchWithStealth = async (options) => { const { gotScraping } = await import('got-scraping'); return gotScraping(options); };
const stealthEngine = require('../core/stealthEngine');
const { executeBatch } = require('../core/errorHandler');

/**
 * Corporate & Social OSINT Module - Pasif Bilgi Toplama
 * 10 Özelliği barındırır.
 */

// --- Direct Homepage Scraping (Emails, Phones, Socials) ---
const scrapeHomepageContactInfo = async (domain) => {
    try {
        let passiveData = {};
        try {
            passiveData = await stealthEngine.fetchPassiveData(`http://www.${domain}`);
        } catch (e) {
            passiveData = await stealthEngine.fetchPassiveData(`https://www.${domain}`);
        }

        const html = passiveData.html || '';

        // 1. Emails
        const emailRegex = /([a-zA-Z0-9._-]+@[a-zA-Z0-9._-]+\.[a-zA-Z0-9_-]+)/gi;
        const rawEmails = html.match(emailRegex) || [];
        const emails = [...new Set(rawEmails.filter(e => 
            !e.endsWith('.png') && 
            !e.endsWith('.jpg') && 
            !e.includes('sentry.io') &&
            e.length < 50
        ))];

        // 2. Phones (Focus on tel: links to avoid huge false positives, plus some generic formats)
        const phoneLinks = html.match(/href=["']tel:([^"']+)["']/gi) || [];
        const extractedPhones = phoneLinks.map(p => p.replace(/href=["']tel:/i, '').replace(/["']/g, '').trim());
        
        // 3. Social Media Links
        const socials = {
            twitter: [],
            linkedin: [],
            facebook: [],
            instagram: [],
            youtube: [],
            github: []
        };

        const hrefs = html.match(/href=["']([^"']+)["']/gi) || [];
        hrefs.forEach(h => {
            const link = h.replace(/href=["']/i, '').replace(/["']/g, '').toLowerCase();
            if (link.includes('twitter.com/') || link.includes('x.com/')) socials.twitter.push(link);
            if (link.includes('linkedin.com/company/')) socials.linkedin.push(link);
            if (link.includes('facebook.com/')) socials.facebook.push(link);
            if (link.includes('instagram.com/')) socials.instagram.push(link);
            if (link.includes('youtube.com/') || link.includes('youtu.be/')) socials.youtube.push(link);
            if (link.includes('github.com/')) socials.github.push(link);
        });

        // Deduplicate
        for (let key in socials) {
            socials[key] = [...new Set(socials[key])];
        }

        return {
            emails_found: emails,
            phone_numbers: [...new Set(extractedPhones)],
            social_footprint: socials
        };
    } catch (e) {
        return { error: 'Failed to scrape homepage for contact info', details: e.message };
    }
};

// --- Social Listening APIs ---
const fetchHackerNews = async (domain) => {
    try {
        const response = await fetchWithStealth({ url: `http://hn.algolia.com/api/v1/search?query=${domain}&hitsPerPage=5`, timeout: { request: 8000 } });
        const data = JSON.parse(response.body);
        if (data && data.hits) {
            return data.hits.map(hit => ({
                title: hit.title || hit.story_title,
                url: hit.url,
                points: hit.points,
                author: hit.author,
                created_at: hit.created_at
            }));
        }
        return [];
    } catch (e) {
        return { error: 'Failed to fetch Hacker News mentions' };
    }
};

const fetchReddit = async (domain) => {
    try {
        const response = await fetchWithStealth({ 
            url: `https://www.reddit.com/search.json?q=${domain}&limit=5`,
            timeout: { request: 8000 }
        });
        const data = JSON.parse(response.body);
        
        if (data && data.data && data.data.children) {
            return data.data.children.map(post => ({
                title: post.data.title,
                subreddit: post.data.subreddit_name_prefixed,
                author: post.data.author,
                score: post.data.score,
                url: `https://reddit.com${post.data.permalink}`
            }));
        }
        return [];
    } catch (e) {
        return { error: 'Failed to fetch Reddit mentions' };
    }
};

// --- Advanced Dork Generation ---
const generateCorporateDorks = (domain) => {
    const encodedDomain = encodeURIComponent(`"${domain}"`);
    const encodedName = encodeURIComponent(`"${domain.split('.')[0]}"`); // e.g. "example"

    return {
        employees: [
            { purpose: "All Employees (LinkedIn)", url: `https://www.google.com/search?q=site:linkedin.com/in/+${encodedDomain}` }
        ],
        executives: [
            { purpose: "C-Level Execs (CEO, CTO, CFO)", url: `https://www.google.com/search?q=site:linkedin.com/in/+${encodedDomain}+AND+(CEO+OR+CTO+OR+CFO+OR+CISO)` }
        ],
        tech_stack_leaks: [
            { purpose: "Job Postings on Greenhouse", url: `https://www.google.com/search?q=site:greenhouse.io+${encodedName}` },
            { purpose: "Job Postings on Lever", url: `https://www.google.com/search?q=site:lever.co+${encodedName}` }
        ],
        intellectual_property: [
            { purpose: "Google Patents Search", url: `https://patents.google.com/?assignee=${encodedName}` }
        ],
        cross_domain_tracking: [
            { purpose: "Reverse Adsense / Analytics Lookup", url: `https://www.google.com/search?q=%22${domain}%22+AND+(%22pub-%22+OR+%22UA-%22+OR+%22GTM-%22)` }
        ]
    };
};

// Main execution block
const analyze = async (domain) => {
    const tasks = [
        { name: 'contact_info', func: () => scrapeHomepageContactInfo(domain) },
        { name: 'hacker_news', func: () => fetchHackerNews(domain) },
        { name: 'reddit', func: () => fetchReddit(domain) }
    ];

    const results = await executeBatch(tasks);

    // Dorks are generated statically based on the domain string
    const corporateDorks = generateCorporateDorks(domain);

    return {
        metadata: {
            domain,
            scannedAt: new Date().toISOString()
        },
        surface_contact_data: results.contact_info.data || {},
        social_listening: {
            hacker_news_mentions: results.hacker_news.data || [],
            reddit_mentions: results.reddit.data || []
        },
        executive_and_hr_dorks: corporateDorks
    };
};

module.exports = {
    analyze
};
