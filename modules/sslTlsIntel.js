const tls = require('tls');
const stealthEngine = require('../core/stealthEngine');
const { executeBatch } = require('../core/errorHandler');

/**
 * SSL/TLS Intelligence Module - Pasif Bilgi Toplama
 * 10 Özelliği barındırır.
 */

const getSslDetails = (domain) => {
    return new Promise((resolve, reject) => {
        const options = {
            host: domain,
            port: 443,
            servername: domain,
            rejectUnauthorized: false, // Self-signed sertifikaları da yakalamak için kapatıyoruz
            minVersion: 'TLSv1', // En düşük desteklenen versiyonları bile yakalamak için (Analiz amaçlı)
        };

        const socket = tls.connect(options, () => {
            try {
                const cert = socket.getPeerCertificate(true); // true = full chain
                const protocol = socket.getProtocol();
                const cipher = socket.getCipher();
                const authorized = socket.authorized;
                const authorizationError = socket.authorizationError;

                if (!cert || Object.keys(cert).length === 0) {
                    socket.end();
                    return reject(new Error('No certificate presented by the server.'));
                }

                // 1. Certificate Authority & Dates
                const issuer = cert.issuer ? cert.issuer.O || cert.issuer.CN : 'Unknown';
                const validFrom = cert.valid_from;
                const validTo = cert.valid_to;
                
                // 2. SAN (Subject Alternative Names)
                const sans = cert.subjectaltname ? cert.subjectaltname.split(',').map(s => s.trim().replace('DNS:', '')) : [];
                
                // 3. Fingerprint (SHA-256)
                const fingerprint256 = cert.fingerprint256;

                // 4. Self-Signed Control
                // Genellikle issuer ve subject aynıysa veya yetkilendirme hatası DEPTH_ZERO_SELF_SIGNED_CERT ise self-signed'dir.
                let isSelfSigned = false;
                if (authorizationError === 'DEPTH_ZERO_SELF_SIGNED_CERT') {
                    isSelfSigned = true;
                } else if (cert.issuer && cert.subject && cert.issuer.CN === cert.subject.CN) {
                    isSelfSigned = true; // Basit eşleştirme
                }

                // 5. CRL / OCSP (Revocation endpoints)
                const ocsp = cert.infoAccess && cert.infoAccess['OCSP - URI'] ? cert.infoAccess['OCSP - URI'] : [];
                const crl = cert.crlDistributionPoints || [];

                socket.end();

                resolve({
                    certificate: {
                        issuer,
                        valid_from: validFrom,
                        valid_to: validTo,
                        days_remaining: Math.floor((new Date(validTo) - new Date()) / (1000 * 60 * 60 * 24)),
                        subject_alternative_names: sans,
                        fingerprint_sha256: fingerprint256,
                        is_self_signed: isSelfSigned,
                        is_trusted: authorized,
                        untrusted_reason: authorizationError || null
                    },
                    revocation: {
                        ocsp_endpoints: ocsp,
                        crl_endpoints: crl
                    },
                    connection: {
                        protocol_negotiated: protocol,
                        cipher_suite: cipher
                    }
                });
            } catch (err) {
                socket.end();
                reject(err);
            }
        });

        socket.on('error', (err) => {
            reject(err);
        });

        // Timeout to prevent hanging
        socket.setTimeout(10000);
        socket.on('timeout', () => {
            socket.destroy();
            reject(new Error('TLS connection timeout'));
        });
    });
};

const getHstsHeader = async (domain) => {
    try {
        const passiveData = await stealthEngine.fetchPassiveData(`https://${domain}`);
        const headers = passiveData.headers || {};
        
        const hsts = headers['strict-transport-security'];
        if (hsts) {
            return {
                enabled: true,
                header_value: hsts,
                includes_subdomains: hsts.toLowerCase().includes('includesubdomains'),
                preload: hsts.toLowerCase().includes('preload')
            };
        }
        return { enabled: false };
    } catch (e) {
        return { error: 'Failed to fetch HSTS header' };
    }
};

const mapVulnerabilities = (protocol, cipher) => {
    const vulns = [];
    
    // Protokol bazlı statik analiz
    if (protocol === 'TLSv1' || protocol === 'TLSv1.0') {
        vulns.push({ risk: 'High', vuln: 'BEAST, POODLE (TLS)', detail: 'TLS 1.0 is deprecated and highly vulnerable.' });
    } else if (protocol === 'TLSv1.1') {
        vulns.push({ risk: 'Medium', vuln: 'Deprecated Protocol', detail: 'TLS 1.1 is obsolete and lacks modern cryptographic support.' });
    } else if (protocol === 'SSLv3') {
        vulns.push({ risk: 'Critical', vuln: 'POODLE', detail: 'SSLv3 is broken and should be disabled.' });
    }

    // Cipher bazlı statik analiz
    if (cipher) {
        const cipherName = cipher.name ? cipher.name.toUpperCase() : '';
        if (cipherName.includes('RC4')) {
            vulns.push({ risk: 'High', vuln: 'Bar Mitzvah', detail: 'RC4 cipher is broken and allows plaintext recovery.' });
        }
        if (cipherName.includes('DES')) {
            vulns.push({ risk: 'High', vuln: 'Sweet32', detail: 'DES/3DES ciphers are vulnerable to collision attacks.' });
        }
        if (cipherName.includes('MD5')) {
            vulns.push({ risk: 'High', vuln: 'SLOTH', detail: 'MD5 is cryptographically broken.' });
        }
        if (cipherName.includes('NULL')) {
            vulns.push({ risk: 'Critical', vuln: 'No Encryption', detail: 'NULL ciphers offer zero encryption.' });
        }
    }

    return vulns;
};

// Main execution block
const analyze = async (domain) => {
    const tasks = [
        { name: 'tls_details', func: () => getSslDetails(domain) },
        { name: 'hsts_header', func: () => getHstsHeader(domain) }
    ];

    const results = await executeBatch(tasks);

    const tlsData = results.tls_details.data || {};
    const hstsData = results.hsts_header.data || {};

    // Güvenlik açıklarını haritalandır (Veri varsa)
    let vulnerabilities = [];
    if (tlsData.connection) {
        vulnerabilities = mapVulnerabilities(tlsData.connection.protocol_negotiated, tlsData.connection.cipher_suite);
    }

    return {
        metadata: {
            domain,
            scannedAt: new Date().toISOString()
        },
        certificate: tlsData.certificate || { error: results.tls_details.error },
        revocation: tlsData.revocation || {},
        negotiation: tlsData.connection || {},
        hsts_policy: hstsData,
        vulnerability_mapping: vulnerabilities,
        security_score: calculatePassiveScore(tlsData, hstsData, vulnerabilities)
    };
};

// Pasif verilere dayanarak basit bir skorlama motoru
const calculatePassiveScore = (tlsData, hstsData, vulns) => {
    let score = 100;
    
    if (vulns.some(v => v.risk === 'Critical')) score -= 50;
    if (vulns.some(v => v.risk === 'High')) score -= 30;
    if (vulns.some(v => v.risk === 'Medium')) score -= 15;

    if (tlsData.certificate) {
        if (tlsData.certificate.is_self_signed) score -= 40;
        if (!tlsData.certificate.is_trusted) score -= 30;
        if (tlsData.certificate.days_remaining < 15) score -= 20;
        if (tlsData.certificate.days_remaining < 0) score -= 50; // Expired
    }

    if (!hstsData.enabled) score -= 10;

    return Math.max(0, score); // Minimum 0
};

module.exports = {
    analyze
};
