const cacheManager = require('../core/cacheManager');

// Modüller
const dnsRecon = require('../modules/dnsRecon');
const networkTopology = require('../modules/networkTopology');
const sslTlsIntel = require('../modules/sslTlsIntel');
const webAppIntel = require('../modules/webAppIntel');
const leakDorking = require('../modules/leakDorking');
const archiveRecon = require('../modules/archiveRecon');
const corporateOsint = require('../modules/corporateOsint');
const advancedThreatIntel = require('../modules/advancedThreatIntel');

/**
 * Universal execution wrapper for all modules.
 * Checks the SQLite cache first. If Cache HIT, returns immediately.
 * If Cache MISS, executes the module, saves to SQLite, and returns.
 */
const executeModule = async (req, res, moduleName, analyzerFunc) => {
    const domain = req.params.domain;
    
    // Basit Domain validasyonu
    if (!domain || typeof domain !== 'string' || !domain.includes('.')) {
        return res.status(400).json({ 
            success: false, 
            error: 'A valid domain parameter is required (e.g. example.com)' 
        });
    }

    // Temizleme (http://, www. vb. kısımları at)
    const cleanDomain = domain.replace(/^(?:https?:\/\/)?(?:www\.)?/i, '').split('/')[0];

    try {
        // 1. Önbellek (Cache) Kontrolü
        const cachedData = await cacheManager.getCache(cleanDomain, moduleName);
        if (cachedData) {
            return res.json({
                success: true,
                cached: true,
                domain: cleanDomain,
                data: cachedData
            });
        }

        // 2. Modül Çalıştırma (Önbellekte yoksa)
        const data = await analyzerFunc(cleanDomain);

        // Eğer modül seviyesinde hata döndüyse (Hata yakalayıcıdan sızan)
        if (data && data.error) {
            return res.status(502).json({
                success: false,
                cached: false,
                error: 'Module execution failed',
                details: data.error
            });
        }

        // 3. Önbelleğe Kaydet (24 Saat TTL)
        await cacheManager.setCache(cleanDomain, moduleName, data);

        // 4. Yanıtı Döndür
        return res.json({
            success: true,
            cached: false,
            domain: cleanDomain,
            data: data
        });

    } catch (error) {
        console.error(`[API Error] Module: ${moduleName} | Domain: ${cleanDomain} | Msg: ${error.message}`);
        return res.status(500).json({
            success: false,
            error: `Internal Server Error during ${moduleName} analysis`,
            details: error.message
        });
    }
};

// Route Handler Fonksiyonları
exports.getDns = (req, res) => executeModule(req, res, 'dnsRecon', dnsRecon.analyze);
exports.getNetwork = (req, res) => executeModule(req, res, 'networkTopology', networkTopology.analyze);
exports.getSsl = (req, res) => executeModule(req, res, 'sslTlsIntel', sslTlsIntel.analyze);
exports.getWeb = (req, res) => executeModule(req, res, 'webAppIntel', webAppIntel.analyze);
exports.getLeak = (req, res) => executeModule(req, res, 'leakDorking', leakDorking.analyze);
exports.getArchive = (req, res) => executeModule(req, res, 'archiveRecon', archiveRecon.analyze);
exports.getCorporate = (req, res) => executeModule(req, res, 'corporateOsint', corporateOsint.analyze);
exports.getThreat = (req, res) => executeModule(req, res, 'advancedThreatIntel', advancedThreatIntel.analyze);
