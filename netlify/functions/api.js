const express = require('express');
const serverless = require('serverless-http');
const dnsChecker = require('../../check_dns_records');

const app = express();

app.get(['/api/check', '/check'], async (req, res) => {
    const domain = req.query.domain;
    const selector = req.query.selector ? req.query.selector.trim() : null;

    if (!domain) {
        return res.status(400).json({ error: 'Domain name is required.' });
    }

    // Clean domain name (e.g. remove http:// or https:// if user pasted a URL)
    let cleanDomain = domain.trim().toLowerCase();
    cleanDomain = cleanDomain.replace(/^(https?:\/\/)?(www\.)?/, '');
    // remove any path components if they pasted a full URL
    cleanDomain = cleanDomain.split('/')[0];

    try {
        // 1. SPF Check
        const spfTxtRecords = await dnsChecker.getTxtRecords(cleanDomain);
        const spfRecords = spfTxtRecords.filter(text => text.trim().toLowerCase().startsWith('v=spf1'));
        const spfResult = dnsChecker.evaluateSpf(spfRecords);

        // 2. DMARC Check
        const dmarcTxtRecords = await dnsChecker.getTxtRecords(`_dmarc.${cleanDomain}`);
        const dmarcRecords = dmarcTxtRecords.filter(text => text.trim().toLowerCase().startsWith('v=dmarc1'));
        const dmarcResult = dnsChecker.evaluateDmarc(dmarcRecords);

        // 3. DKIM Check
        let dkimResult = {};
        if (selector) {
            const dkimTxtRecords = await dnsChecker.getTxtRecords(`${selector}._domainkey.${cleanDomain}`);
            const dkimRecords = dkimTxtRecords.filter(text => {
                const trimmed = text.trim().toLowerCase();
                return trimmed.includes('p=') && !trimmed.startsWith('v=spf1') && !trimmed.startsWith('v=dmarc1');
            });
            const evalResult = await dnsChecker.evaluateDkim(dkimRecords);
            dkimResult = {
                type: 'specified',
                selector: selector,
                checked: [selector],
                resolved: dkimRecords.length > 0 ? [selector] : [],
                verdict: evalResult.verdict,
                record: evalResult.record || null,
                reason: evalResult.reason
            };
        } else {
            const commonSelectors = ['default', 'google', 'k1', 'mail', 'mail2', 'sig1', 'selector1', 'selector2'];
            const resolved = [];
            const results = [];
            let foundAny = false;

            for (const sel of commonSelectors) {
                const dkimTxtRecords = await dnsChecker.getTxtRecords(`${sel}._domainkey.${cleanDomain}`);
                const dkimRecords = dkimTxtRecords.filter(text => {
                    const trimmed = text.trim().toLowerCase();
                    return trimmed.includes('p=') && !trimmed.startsWith('v=spf1') && !trimmed.startsWith('v=dmarc1');
                });

                if (dkimRecords.length > 0) {
                    foundAny = true;
                    resolved.push(sel);
                    const evalResult = await dnsChecker.evaluateDkim(dkimRecords);
                    results.push({
                        selector: sel,
                        verdict: evalResult.verdict,
                        record: evalResult.record || null,
                        reason: evalResult.reason
                    });
                }
            }

            let overallVerdict = 'INFO';
            let overallReason = 'No DKIM records were found using common selectors. Since DKIM records require a specific selector to be queried, we could not verify your DKIM configuration without it. If you know your DKIM selector, please enter it to run a targeted verification check.';

            if (foundAny) {
                const hasPass = results.some(r => r.verdict === 'PASS');
                const hasWarn = results.some(r => r.verdict === 'WARN');
                if (hasPass) {
                    overallVerdict = 'PASS';
                    overallReason = 'Valid DKIM record(s) found and verified successfully.';
                } else if (hasWarn) {
                    overallVerdict = 'WARN';
                    overallReason = 'DKIM records were found, but contain configuration warnings.';
                } else {
                    overallVerdict = 'FAIL';
                    overallReason = 'DKIM records were found, but all failed verification checks.';
                }
            }

            dkimResult = {
                type: 'scanned',
                checked: commonSelectors,
                resolved: resolved,
                results: results,
                verdict: overallVerdict,
                reason: overallReason
            };
        }

        res.json({
            domain: cleanDomain,
            spf: {
                verdict: spfResult.verdict,
                record: spfResult.record || null,
                reason: spfResult.reason
            },
            dmarc: {
                verdict: dmarcResult.verdict,
                record: dmarcResult.record || null,
                reason: dmarcResult.reason,
                policy: dmarcResult.policy || null
            },
            dkim: dkimResult
        });

    } catch (error) {
        console.error('API Error:', error);
        res.status(500).json({ error: 'An unexpected error occurred during DNS queries: ' + error.message });
    }
});

module.exports = {
    app,
    handler: serverless(app)
};
