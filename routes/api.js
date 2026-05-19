const express = require('express');
const router = express.Router();
const reconController = require('../controllers/reconController');

// Hoşgeldin Uç Noktası
router.get('/', (req, res) => {
    res.json({
        message: "Welcome to Cyber Recon & OSINT Gateway API",
        version: "1.0.0",
        docs: "https://rapidapi.com/your-profile/api/cyber-recon-osint",
        endpoints: [
            "/api/v1/dns/:domain",
            "/api/v1/network/:domain",
            "/api/v1/ssl/:domain",
            "/api/v1/web/:domain",
            "/api/v1/leak/:domain",
            "/api/v1/archive/:domain",
            "/api/v1/corporate/:domain",
            "/api/v1/threat/:domain"
        ]
    });
});

// Modüler İstihbarat Uç Noktaları
router.get('/dns/:domain', reconController.getDns);
router.get('/network/:domain', reconController.getNetwork);
router.get('/ssl/:domain', reconController.getSsl);
router.get('/web/:domain', reconController.getWeb);
router.get('/leak/:domain', reconController.getLeak);
router.get('/archive/:domain', reconController.getArchive);
router.get('/corporate/:domain', reconController.getCorporate);
router.get('/threat/:domain', reconController.getThreat);

module.exports = router;
