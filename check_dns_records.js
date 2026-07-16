const dns = require('dns');
dns.setServers(['8.8.8.8', '1.1.1.1']);

/**
 * Safely fetches TXT records for a hostname, returning an empty array if none exist.
 */
async function getTxtRecords(hostname) {
    try {
        const records = await dns.promises.resolveTxt(hostname);
        return records.map(record => record.join(''));
    } catch (err) {
        if (err.code === 'ENODATA' || err.code === 'ENOTFOUND') {
            return [];
        }
        throw err;
    }
}

/**
 * Evaluates SPF records and assigns a verdict.
 */
function evaluateSpf(records) {
    if (records.length === 0) {
        return {
            verdict: 'FAIL',
            reason: 'No SPF record found. Email servers cannot verify outgoing mail sources, which heavily increases the risk of emails being marked as spam or phishing.'
        };
    }
    if (records.length > 1) {
        return {
            verdict: 'FAIL',
            reason: `Multiple SPF records found (${records.length}). Having more than one SPF record is invalid and causes receiving mail servers to automatically fail validation.`
        };
    }

    const record = records[0];
    const terms = record.split(/\s+/);
    
    // Find the 'all' mechanism (e.g., -all, ~all, ?all, +all)
    const allTerm = terms.find(t => t.toLowerCase().endsWith('all'));
    if (!allTerm) {
        return {
            verdict: 'WARN',
            record,
            reason: 'SPF record is missing an "all" mechanism (like "~all" or "-all"). This leaves your policy open and won\'t explicitly flag unauthorized senders.'
        };
    }

    const allLower = allTerm.toLowerCase();
    if (allLower === '+all' || allLower === 'all') {
        return {
            verdict: 'FAIL',
            record,
            reason: 'SPF record ends with "+all" or "all" (Pass). This explicitly authorizes the entire internet to send email on behalf of your domain, defeating the purpose of SPF.'
        };
    }

    if (allLower === '?all') {
        return {
            verdict: 'WARN',
            record,
            reason: 'SPF record uses "?all" (Neutral). This policy tells receiver servers that your SPF rules are indecisive, offering no real protection against spoofing.'
        };
    }

    // Check nested lookup count (RFC 7208 limits this to 10)
    let lookupCount = 0;
    terms.forEach(term => {
        const lower = term.toLowerCase();
        if (lower.startsWith('include:') || 
            lower.startsWith('a:') ||
            lower.startsWith('a/') ||
            lower === 'a' || 
            lower.startsWith('mx') || 
            lower.startsWith('ptr') || 
            lower.startsWith('exists:') || 
            lower.startsWith('redirect=')) {
            lookupCount++;
        }
    });

    if (lookupCount > 10) {
        return {
            verdict: 'WARN',
            record,
            reason: `SPF record contains ${lookupCount} nested lookup mechanisms. The RFC limit is 10. Recipient servers may fail to validate this record.`
        };
    }

    return {
        verdict: 'PASS',
        record,
        reason: `Valid SPF record found with a secure enforcement policy (${allTerm}).`
    };
}

/**
 * Evaluates DMARC records and assigns a verdict.
 */
function evaluateDmarc(records) {
    if (records.length === 0) {
        return {
            verdict: 'FAIL',
            reason: 'No DMARC record found. Without DMARC, receiver servers cannot enforce SPF/DKIM validation failures, and you cannot monitor authentication reports.'
        };
    }
    if (records.length > 1) {
        return {
            verdict: 'FAIL',
            reason: `Multiple DMARC records found (${records.length}). Only one DMARC record is allowed per domain.`
        };
    }

    const record = records[0];
    const tags = {};
    record.split(';').forEach(part => {
        const index = part.indexOf('=');
        if (index !== -1) {
            const key = part.slice(0, index).trim().toLowerCase();
            const val = part.slice(index + 1).trim();
            if (key) tags[key] = val;
        }
    });

    // Check DMARC version
    if (!tags.v || tags.v.toUpperCase() !== 'DMARC1') {
        return {
            verdict: 'FAIL',
            record,
            reason: 'DMARC record is missing or has an invalid version tag (must start with "v=DMARC1").'
        };
    }

    // Check DMARC policy (p)
    if (!tags.p) {
        return {
            verdict: 'FAIL',
            record,
            reason: 'DMARC record is missing the policy tag ("p="), which defines how to handle spoofed emails.'
        };
    }

    const policy = tags.p.toLowerCase();
    if (!['none', 'quarantine', 'reject'].includes(policy)) {
        return {
            verdict: 'FAIL',
            record,
            reason: `Invalid DMARC policy "p=${tags.p}". Policy must be "none", "quarantine", or "reject".`
        };
    }

    if (policy === 'none') {
        return {
            verdict: 'WARN',
            record,
            policy,
            reason: 'DMARC policy is set to "p=none" (monitoring only). This is not an error; it is a standard monitoring policy used to collect activity reports without affecting email delivery. However, it does not actively prevent spoofers from sending emails on your behalf. We recommend transitioning to a stricter enforcement policy ("quarantine" or "reject") once you have verified your legitimate email sending sources.'
        };
    }

    // Check aggregate reporting (rua)
    if (!tags.rua) {
        return {
            verdict: 'WARN',
            record,
            policy,
            reason: `DMARC policy is set to "${policy}", but no aggregate reporting URI ("rua") is specified. You will not receive domain activity reports.`
        };
    }

    return {
        verdict: 'PASS',
        record,
        policy,
        reason: `Valid DMARC record found with policy "p=${policy}" and aggregate reporting enabled.`
    };
}

async function evaluateDkim(records) {
    if (records.length === 0) {
        return {
            verdict: 'FAIL',
            reason: 'No DKIM records found for this domain. Please add at least one DKIM record to enable DKIM authentication and prevent email spoofing.'
        };
    }

    if (records.length > 1) {
        return {
            verdict: 'WARN',
            reason: `Multiple DKIM records found (${records.length}). Ideally, you should only have one DKIM record per domain, but multiple records can coexist as long as they are valid and don't conflict.`
        };
    }

    const record = records[0];
    const tags = {};
    record.split(';').forEach(part => {
        const index = part.indexOf('=');
        if (index !== -1) {
            const key = part.slice(0, index).trim().toLowerCase();
            const val = part.slice(index + 1).trim();
            if (key) tags[key] = val;
        }
    });

    // Check version if present
    if (tags.hasOwnProperty('v')) {
        if (tags.v !== 'DKIM1') {
            return {
                verdict: 'FAIL',
                record,
                reason: `Invalid DKIM version "v=${tags.v}". The version tag, if present, must be exactly "DKIM1".`
            };
        }

        // According to RFC 6376, if "v" is specified, it MUST be the first tag in the record
        const trimmedRecord = record.trim();
        const firstTagMatch = trimmedRecord.match(/^([^=]+)=/);
        if (firstTagMatch) {
            const firstTag = firstTagMatch[1].trim().toLowerCase();
            if (firstTag !== 'v') {
                return {
                    verdict: 'FAIL',
                    record,
                    reason: 'The DKIM version tag "v" is present but is not the first tag in the record. According to RFC 6376, the "v" tag must be the first tag if it is included.'
                };
            }
        }
    }

    // Check public key tag (p)
    if (!tags.hasOwnProperty('p')) {
        return {
            verdict: 'FAIL',
            record,
            reason: 'DKIM record is missing the required public key tag ("p=").'
        };
    }

    if (tags.p === '') {
        return {
            verdict: 'WARN',
            record,
            reason: 'The DKIM public key tag ("p=") is empty, indicating this public key has been explicitly revoked. Emails signed with this selector will fail DKIM verification.'
        };
    }

    // Validate key type 'k' if present
    if (tags.k) {
        const kLower = tags.k.toLowerCase();
        if (!['rsa', 'ed25519'].includes(kLower)) {
            return {
                verdict: 'FAIL',
                record,
                reason: `Invalid key type "k=${tags.k}". Key type must be "rsa" or "ed25519".`
            };
        }
    }

    // Validate service type 's' if present
    if (tags.s) {
        const sLower = tags.s.toLowerCase();
        const services = sLower.split(':').map(s => s.trim());
        const hasWildcard = services.includes('*');
        const hasEmail = services.includes('email');
        if (!hasWildcard && !hasEmail) {
            return {
                verdict: 'WARN',
                record,
                reason: `Service type "s=${tags.s}" does not include "email" or wildcard "*". This record will not be used for email authentication.`
            };
        }
    }

    // Validate flags 't' if present
    if (tags.t) {
        const flags = tags.t.split(':').map(f => f.trim().toLowerCase());
        if (flags.includes('y')) {
            return {
                verdict: 'WARN',
                record,
                reason: 'DKIM record is in testing mode ("t=y"). Mail servers might not enforce the policy for messages that fail verification.'
            };
        }
    }

    // Validate public key formatting and size
    const crypto = require('crypto');
    try {
        if (tags.k && tags.k.toLowerCase() === 'ed25519') {
            const pBuffer = Buffer.from(tags.p, 'base64');
            if (pBuffer.length !== 32) {
                return {
                    verdict: 'FAIL',
                    record,
                    reason: `Invalid Ed25519 public key size. The public key must be exactly 32 bytes (got ${pBuffer.length} bytes after Base64 decoding).`
                };
            }
            const key = crypto.createPublicKey({
                key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), pBuffer]),
                format: 'der',
                type: 'spki'
            });
            return {
                verdict: 'PASS',
                record,
                reason: 'Valid Ed25519 DKIM record found with a secure 32-byte public key.'
            };
        }

        const key = crypto.createPublicKey({
            key: Buffer.from(tags.p, 'base64'),
            format: 'der',
            type: 'spki'
        });

        if (key.asymmetricKeyType === 'rsa') {
            const keySize = key.asymmetricKeyDetails ? key.asymmetricKeyDetails.modulusLength : null;
            if (keySize) {
                if (keySize < 1024) {
                    return {
                        verdict: 'FAIL',
                        record,
                        reason: `DKIM public key size is ${keySize} bits. Keys under 1024 bits are insecure and easily cracked.`
                    };
                } else if (keySize < 2048) {
                    return {
                        verdict: 'WARN',
                        record,
                        reason: `DKIM public key size is ${keySize} bits. While valid, a key size of at least 2048 bits is highly recommended for modern security standards.`
                    };
                }
            }
        }
    } catch (e) {
        return {
            verdict: 'FAIL',
            record,
            reason: `Invalid public key format in tag "p=". The value must be a valid Base64-encoded SubjectPublicKeyInfo (SPKI) public key in DER format. Error: ${e.message}`
        };
    }

    return {
        verdict: 'PASS',
        record,
        reason: 'Valid DKIM record found with a secure public key configuration.'
    };
}

async function checkDomain(domain, selector) {
    try {
        console.log(`Checking DNS Records for: ${domain}\n`);

        // Fetch and evaluate SPF
        const txtRecords = await getTxtRecords(domain);
        const spfRecords = txtRecords.filter(text => text.trim().toLowerCase().startsWith('v=spf1'));
        const spfResult = evaluateSpf(spfRecords);

        console.log('--- SPF Result ---');
        console.log(`Verdict: ${spfResult.verdict}`);
        if (spfResult.record) console.log(`Record : ${spfResult.record}`);
        console.log(`Reason : ${spfResult.reason}\n`);

        // Fetch and evaluate DMARC
        const dmarcTxtRecords = await getTxtRecords(`_dmarc.${domain}`);
        const dmarcRecords = dmarcTxtRecords.filter(text => text.trim().toLowerCase().startsWith('v=dmarc1'));
        const dmarcResult = evaluateDmarc(dmarcRecords);

        console.log('--- DMARC Result ---');
        console.log(`Verdict: ${dmarcResult.verdict}`);
        if (dmarcResult.record) console.log(`Record : ${dmarcResult.record}`);
        console.log(`Reason : ${dmarcResult.reason}\n`);

        // Fetch and evaluate DKIM
        if (selector) {
            const dkimTxtRecords = await getTxtRecords(`${selector}._domainkey.${domain}`);
            const dkimRecords = dkimTxtRecords.filter(text => {
                const trimmed = text.trim().toLowerCase();
                return trimmed.includes('p=') && !trimmed.startsWith('v=spf1') && !trimmed.startsWith('v=dmarc1');
            });
            const dkimResult = await evaluateDkim(dkimRecords);

            console.log(`--- DKIM Result (Selector: ${selector}) ---`);
            console.log(`Verdict: ${dkimResult.verdict}`);
            if (dkimResult.record) console.log(`Record : ${dkimResult.record}`);
            console.log(`Reason : ${dkimResult.reason}\n`);
        } else {
            console.log('--- DKIM Result ---');
            console.log('Scanning common selectors: default, google, k1, mail, mail2, sig1, selector1, selector2...\n');
            const commonSelectors = ['default', 'google', 'k1', 'mail', 'mail2', 'sig1', 'selector1', 'selector2'];
            let foundAny = false;

            for (const sel of commonSelectors) {
                const dkimTxtRecords = await getTxtRecords(`${sel}._domainkey.${domain}`);
                const dkimRecords = dkimTxtRecords.filter(text => {
                    const trimmed = text.trim().toLowerCase();
                    return trimmed.includes('p=') && !trimmed.startsWith('v=spf1') && !trimmed.startsWith('v=dmarc1');
                });

                if (dkimRecords.length > 0) {
                    foundAny = true;
                    const dkimResult = await evaluateDkim(dkimRecords);
                    console.log(`Selector: ${sel}`);
                    console.log(`Verdict : ${dkimResult.verdict}`);
                    if (dkimResult.record) console.log(`Record  : ${dkimResult.record}`);
                    console.log(`Reason  : ${dkimResult.reason}\n`);
                }
            }

            if (!foundAny) {
                console.log('Verdict: INFO');
                console.log('Reason : No DKIM records found using common selectors. Since DKIM records require a specific selector to be queried, we could not verify your DKIM configuration. Specify your selector as a command line argument (e.g. node check_dns_records.js domain.com selector) to verify.\n');
            }
        }

    } catch (err) {
        console.error('An unexpected error occurred during verification:', err.message || err);
    }
}

if (require.main === module) {
    const args = process.argv.slice(2);
    const domain = args[0] || 'vision71tech.com';
    const selector = args[1] || null;
    checkDomain(domain, selector);
}

module.exports = {
    getTxtRecords,
    evaluateSpf,
    evaluateDmarc,
    evaluateDkim,
    checkDomain
};