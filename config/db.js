const sqlite3 = require('sqlite3').verbose();
const path = require('path');
const fs = require('fs');

const dbPath = path.resolve(__dirname, '../data');

// Veri klasörünü oluştur
if (!fs.existsSync(dbPath)) {
    fs.mkdirSync(dbPath, { recursive: true });
}

const db = new sqlite3.Database(path.join(dbPath, 'cache.db'), (err) => {
    if (err) {
        console.error('SQLite Database Connection Error:', err.message);
    } else {
        console.log('Connected to the SQLite database.');
        // Enable Write-Ahead Logging to prevent SQLITE_BUSY under concurrent writes
        db.exec('PRAGMA journal_mode=WAL;', (pragmaErr) => {
            if (pragmaErr) console.error('Failed to set WAL mode:', pragmaErr.message);
            initializeDB();
        });
    }
});

function initializeDB() {
    const initQuery = `
        CREATE TABLE IF NOT EXISTS osint_cache (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            domain TEXT NOT NULL,
            module TEXT NOT NULL,
            data TEXT NOT NULL,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );
        CREATE INDEX IF NOT EXISTS idx_domain_module ON osint_cache(domain, module);
        CREATE INDEX IF NOT EXISTS idx_created_at ON osint_cache(created_at);
    `;

    db.exec(initQuery, (err) => {
        if (err) {
            console.error('Failed to initialize database tables:', err.message);
        } else {
            console.log('Database tables initialized successfully.');
        }
    });
}

module.exports = db;
