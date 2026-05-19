const db = require('../config/db');
const NodeCache = require('node-cache');

// L1 In-Memory Cache (RAM) - TTL 24 Hours
// NodeCache cleans up expired keys automatically
const memoryCache = new NodeCache({ stdTTL: 86400, checkperiod: 120 });

// L2 Disk Cache (SQLite) - 24 hours = 24 * 60 * 60 * 1000 ms
const CACHE_TTL_MS = 24 * 60 * 60 * 1000; 

class CacheManager {
    /**
     * Önbellekten veri getirir (Önce L1 RAM, sonra L2 SQLite)
     * @param {string} domain - Hedef domain
     * @param {string} module - Modül adı (örn: dnsRecon, networkTopology)
     * @returns {Promise<Object|null>}
     */
    static async getCache(domain, module) {
        const cacheKey = `${module}_${domain}`;

        // 1. L1 (RAM) Cache Kontrolü
        const ramData = memoryCache.get(cacheKey);
        if (ramData) {
            console.log(`[Cache L1 HIT] ${module} -> ${domain}`);
            return ramData;
        }

        // 2. L2 (SQLite) Cache Kontrolü
        return new Promise((resolve, reject) => {
            const query = `
                SELECT data, created_at 
                FROM osint_cache 
                WHERE domain = ? AND module = ? 
                ORDER BY created_at DESC 
                LIMIT 1
            `;

            db.get(query, [domain, module], (err, row) => {
                if (err) {
                    console.error(`Cache Read Error [${domain} - ${module}]:`, err.message);
                    return resolve(null);
                }

                if (!row) return resolve(null);

                const createdAtDate = new Date(row.created_at + 'Z'); // UTC zamanı
                const now = new Date();
                const diff = now - createdAtDate;

                // 24 saat kontrolü
                if (diff > CACHE_TTL_MS) {
                    return resolve(null);
                }

                try {
                    const parsedData = JSON.parse(row.data);
                    
                    // L2'de bulundu, L1'e de ekle ki bir sonraki sorgu diske inmesin
                    memoryCache.set(cacheKey, parsedData);
                    console.log(`[Cache L2 HIT] ${module} -> ${domain}`);
                    
                    return resolve(parsedData);
                } catch (parseError) {
                    console.error('JSON Parse Error in Cache:', parseError);
                    return resolve(null);
                }
            });
        });
    }

    /**
     * Veriyi önbelleğe kaydeder (L1 RAM ve L2 SQLite)
     * @param {string} domain - Hedef domain
     * @param {string} module - Modül adı
     * @param {Object} data - Kaydedilecek JSON veri
     * @returns {Promise<boolean>}
     */
    static async setCache(domain, module, data) {
        const cacheKey = `${module}_${domain}`;
        
        // 1. L1 (RAM) Cache'e yaz
        memoryCache.set(cacheKey, data);

        // 2. L2 (SQLite) Cache'e yaz
        return new Promise((resolve, reject) => {
            const jsonString = JSON.stringify(data);
            const query = `
                INSERT INTO osint_cache (domain, module, data) 
                VALUES (?, ?, ?)
            `;

            db.run(query, [domain, module, jsonString], function(err) {
                if (err) {
                    console.error(`Cache Write Error [${domain} - ${module}]:`, err.message);
                    return resolve(false);
                }
                resolve(true);
            });
        });
    }

    /**
     * 24 saatten eski L2 cache verilerini temizler (Cron vb. ile periyodik çalıştırılabilir)
     */
    static async cleanup() {
        return new Promise((resolve, reject) => {
            const query = `
                DELETE FROM osint_cache 
                WHERE created_at <= datetime('now', '-24 hours')
            `;

            db.run(query, function(err) {
                if (err) {
                    console.error('Cache Cleanup Error:', err.message);
                    return resolve(false);
                }
                console.log(`Cache Cleanup: Deleted ${this.changes} old records.`);
                resolve(true);
            });
        });
    }
}

module.exports = CacheManager;
