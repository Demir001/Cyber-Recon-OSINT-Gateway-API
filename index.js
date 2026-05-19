require('dotenv').config();
const express = require('express');
const cors = require('cors');

// Veritabanı ve Stealth Motoru (Uygulama kapanırken temizlik yapmak için)
require('./config/db');
const stealthEngine = require('./core/stealthEngine');

// Rotalar
const apiRoutes = require('./routes/api');

const app = express();
const PORT = process.env.PORT || 3000;

// Middleware
app.use(express.json());
app.use(cors()); // RapidAPI veya Frontend için izinler (Özelleştirilebilir)

// Güvenlik & Rate Limit (RapidAPI halledeceği için sunucu tarafında opsiyonel bırakıyoruz)
app.disable('x-powered-by');

// API Rotaları (v1)
app.use('/api/v1', apiRoutes);

// Kök Dizin
app.get('/', (req, res) => {
    res.json({
        service: "Cyber Recon & OSINT Gateway",
        status: "Online",
        version: "1.0.0"
    });
});

// 404 Catch
app.use((req, res) => {
    res.status(404).json({ error: "Endpoint not found. Use /api/v1/..." });
});

// Global Error Handler
app.use((err, req, res, next) => {
    console.error('[Express Fatal Error]', err.stack);
    res.status(500).json({ error: "Internal Server Error", details: err.message });
});

// Sunucuyu Başlatma Fonksiyonu
const startServer = async () => {
    try {
        console.log('[System] SQLite Database Initialized.');

        // 2. Express'i Dinlemeye Başla
        const server = app.listen(PORT, () => {
            console.log(`[System] Cyber Recon API is running on http://localhost:${PORT}`);
        });

        // 3. Zarif Kapanış (Graceful Shutdown) için Signal Yakalayıcılar
        const shutdown = async () => {
            console.log('\n[System] Graceful shutdown initiated...');
            server.close(async () => {
                console.log('[System] Express server closed.');
                await stealthEngine.close();
                process.exit(0);
            });

            // Eğer 10 saniye içinde kapanmazsa zorla kapat
            setTimeout(() => {
                console.error('[System] Forced shutdown due to timeout.');
                process.exit(1);
            }, 10000);
        };

        process.on('SIGINT', shutdown);
        process.on('SIGTERM', shutdown);

    } catch (error) {
        console.error('[System] Failed to start server:', error);
        process.exit(1);
    }
};

// Başlat
startServer();
