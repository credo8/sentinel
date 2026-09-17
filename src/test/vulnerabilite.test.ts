import * as assert from 'assert';
import {
    comparerSeverite,
    creerVulnerabilite,
    genererHashVulnerabilite,
    severiteVersNiveau
} from '../types/Vulnerabilite';

suite('Vulnerabilite Helpers', () => {
    test('severiteVersNiveau maps correctly', () => {
        assert.strictEqual(severiteVersNiveau('CRITIQUE'), 4);
        assert.strictEqual(severiteVersNiveau('HAUTE'), 3);
        assert.strictEqual(severiteVersNiveau('MOYENNE'), 2);
        assert.strictEqual(severiteVersNiveau('BASSE'), 1);
    });

    test('comparerSeverite orders severities', () => {
        assert.ok(comparerSeverite('CRITIQUE', 'HAUTE') > 0);
        assert.ok(comparerSeverite('BASSE', 'MOYENNE') < 0);
        assert.strictEqual(comparerSeverite('HAUTE', 'HAUTE'), 0);
    });

    test('genererHashVulnerabilite is deterministic', () => {
        const base = {
            id: 'id-1',
            idRegle: 'xss',
            nom: 'XSS',
            categorie: 'XSS',
            severite: 'HAUTE' as const,
            confidence: 90,
            fichier: 'a.ts',
            ligne: 10,
            colonne: 4,
            message: 'msg',
            descriptionDetaillee: 'desc',
            impactSecurite: 'impact',
            scenarioAttaque: 'scenario',
            contexteCode: 'ctx',
            codeVulnerable: 'x',
            ignoree: false,
            dateDetection: new Date('2026-01-01T00:00:00.000Z'),
            complexiteExploitation: 'MOYENNE' as const,
            impactMetier: 'MOYEN' as const
        };
        const hash1 = genererHashVulnerabilite(base);
        const hash2 = genererHashVulnerabilite({ ...base });

        assert.strictEqual(hash1, hash2);
    });

    test('genererHashVulnerabilite changes when security-relevant fields change', () => {
        const base = {
            id: 'id-1',
            idRegle: 'xss',
            nom: 'XSS',
            categorie: 'XSS',
            severite: 'HAUTE' as const,
            confidence: 90,
            fichier: 'a.ts',
            ligne: 10,
            colonne: 4,
            message: 'msg',
            descriptionDetaillee: 'desc',
            impactSecurite: 'impact',
            scenarioAttaque: 'scenario',
            contexteCode: 'ctx',
            codeVulnerable: 'x',
            ignoree: false,
            dateDetection: new Date('2026-01-01T00:00:00.000Z'),
            complexiteExploitation: 'MOYENNE' as const,
            impactMetier: 'MOYEN' as const
        };

        const hashBase = genererHashVulnerabilite(base);
        const hashMessageChange = genererHashVulnerabilite({
            ...base,
            message: 'msg-different'
        });

        assert.notStrictEqual(hashBase, hashMessageChange);
    });

    test('creerVulnerabilite sets defaults and hash', () => {
        const vuln = creerVulnerabilite({
            idRegle: 'injection-sql',
            fichier: 'index.ts',
            ligne: 1,
            colonne: 0,
            codeVulnerable: 'SELECT * FROM users'
        });

        assert.strictEqual(vuln.idRegle, 'injection-sql');
        assert.strictEqual(vuln.severite, 'MOYENNE');
        assert.ok(vuln.id.length > 0);
        assert.ok(vuln.hashDetection.length > 0);
    });
});
