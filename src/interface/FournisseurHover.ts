import * as vscode from 'vscode';
import { Vulnerabilite, Severite, Correction } from '../types/Vulnerabilite';

interface ConfigurationHover {
    format: 'riche' | 'simple' | 'compact';
    afficherImpact: boolean;
    afficherScenario: boolean;
    afficherCorrection: boolean;
    afficherRessources: boolean;
    maxHauteur: number;
    maxLargeur: number;
    delaiApparition: number;
    animation: boolean;
}

export class FournisseurHover implements vscode.HoverProvider {
    private vulnerabilitesParFichier: Map<string, Vulnerabilite[]> = new Map();
    private configuration: ConfigurationHover;
    private cacheHover: Map<string, { hover: vscode.Hover; timestamp: number }> = new Map();
    private readonly TTL_CACHE = 30000;
    private abonnementConfiguration: vscode.Disposable | undefined;

    constructor() {
        this.configuration = this.chargerConfiguration();

        this.abonnementConfiguration = vscode.workspace.onDidChangeConfiguration((e) => {
            if (e.affectsConfiguration('sentinel.hover')) {
                this.configuration = this.chargerConfiguration();
                this.cacheHover.clear();
            }
        });
    }

    async provideHover(
        document: vscode.TextDocument,
        position: vscode.Position,
        _token: vscode.CancellationToken
    ): Promise<vscode.Hover | null> {
        const vulnerabilites = this.vulnerabilitesParFichier.get(document.uri.toString());
        if (!vulnerabilites || vulnerabilites.length === 0) {
            return null;
        }

        const vulnerabilite = this.trouverVulnerabiliteAPosition(vulnerabilites, position);
        if (!vulnerabilite) {
            return null;
        }

        const cleCache = this.genererCleCache(vulnerabilite, position, document.uri.toString());
        const cacheEntry = this.cacheHover.get(cleCache);
        if (cacheEntry && (Date.now() - cacheEntry.timestamp) < this.TTL_CACHE) {
            return cacheEntry.hover;
        }

        const contenuHover = this.creerContenuHover(vulnerabilite);
        const hover = new vscode.Hover(contenuHover);

        this.cacheHover.set(cleCache, { hover, timestamp: Date.now() });
        if (this.cacheHover.size > 50) {
            this.nettoyerCache();
        }

        return hover;
    }

    definirVulnerabilites(uri: vscode.Uri, vulnerabilites: Vulnerabilite[]): void {
        this.vulnerabilitesParFichier.set(uri.toString(), vulnerabilites);
        this.nettoyerCacheFichier(uri);
    }

    effacerVulnerabilites(uri: vscode.Uri): void {
        this.vulnerabilitesParFichier.delete(uri.toString());
        this.nettoyerCacheFichier(uri);
    }

    obtenirConfiguration(): ConfigurationHover {
        return { ...this.configuration };
    }

    mettreAJourConfiguration(configuration: Partial<ConfigurationHover>): void {
        this.configuration = { ...this.configuration, ...configuration };
        this.cacheHover.clear();
    }

    nettoyerCache(): void {
        const maintenant = Date.now();
        for (const [cle, valeur] of this.cacheHover.entries()) {
            if (maintenant - valeur.timestamp > this.TTL_CACHE) {
                this.cacheHover.delete(cle);
            }
        }
    }

    private trouverVulnerabiliteAPosition(
        vulnerabilites: Vulnerabilite[],
        position: vscode.Position
    ): Vulnerabilite | null {
        const surLigne = vulnerabilites.filter((v) => (v.ligne - 1) === position.line);
        if (surLigne.length === 0) {
            return null;
        }

        const avecDistance = surLigne.map((v) => {
            const debut = Math.max(0, v.colonne);
            const fin = v.endColonne ?? (debut + Math.max(1, v.codeVulnerable?.length ?? 10));
            const dansPlage = position.character >= debut && position.character <= fin;
            const distance = dansPlage
                ? 0
                : Math.min(Math.abs(position.character - debut), Math.abs(position.character - fin));
            return { vuln: v, distance, dansPlage, debut, fin };
        });

        const candidats = avecDistance
            .filter((c) => c.dansPlage)
            .sort((a, b) => {
                if (a.distance !== b.distance) {
                    return a.distance - b.distance;
                }
                const tailleA = a.fin - a.debut;
                const tailleB = b.fin - b.debut;
                if (tailleA !== tailleB) {
                    return tailleA - tailleB;
                }
                return (b.vuln.confidence ?? 0) - (a.vuln.confidence ?? 0);
            });

        return candidats.length > 0 ? candidats[0].vuln : null;
    }

    private creerContenuHover(vulnerabilite: Vulnerabilite): vscode.MarkdownString {
        const markdown = new vscode.MarkdownString('', true);
        markdown.isTrusted = true;
        markdown.supportHtml = true;

        switch (this.configuration.format) {
            case 'riche':
                this.ajouterContenuRiche(markdown, vulnerabilite);
                break;
            case 'simple':
                this.ajouterContenuSimple(markdown, vulnerabilite);
                break;
            case 'compact':
                this.ajouterContenuCompact(markdown, vulnerabilite);
                break;
        }

        this.ajouterFooter(markdown, vulnerabilite);
        return markdown;
    }

    private ajouterContenuRiche(markdown: vscode.MarkdownString, vulnerabilite: Vulnerabilite): void {
        const couleurRegle = this.obtenirCouleurRegle(vulnerabilite.idRegle);
        const couleurSev   = this.obtenirCouleurSeverite(vulnerabilite.severite);
        const icone        = this.obtenirIconeSeverite(vulnerabilite.severite);
        const lang         = this.obtenirLangageCode(vulnerabilite.fichier);

        // ── En-tête : icône sévérité + nom de la règle coloré ──────────────
        markdown.appendMarkdown(
            `$(${icone}) <span style="color:${couleurSev}">**${vulnerabilite.severite}**</span>` +
            `&nbsp;&nbsp;<span style="color:${couleurRegle}">**${vulnerabilite.nom}**</span>\n\n`
        );

        // ── Problème détecté (message contextuel — affiché une seule fois) ──
        // Ne l'afficher que s'il apporte vraiment quelque chose de différent du nom
        const messageUtile = vulnerabilite.message
            && vulnerabilite.message.trim() !== vulnerabilite.nom.trim()
            && vulnerabilite.message.trim().length > 0;
        if (messageUtile) {
            markdown.appendMarkdown(`> ${vulnerabilite.message}\n\n`);
        }

        markdown.appendMarkdown('---\n\n');

        // ── Description ─────────────────────────────────────────────────────
        if (vulnerabilite.descriptionDetaillee) {
            markdown.appendMarkdown(`**Description**\n\n`);
            markdown.appendMarkdown(`${vulnerabilite.descriptionDetaillee}\n\n`);
        }

        // ── Impact ──────────────────────────────────────────────────────────
        if (this.configuration.afficherImpact && vulnerabilite.impactSecurite) {
            markdown.appendMarkdown(`**Impact**\n\n`);
            markdown.appendMarkdown(`${vulnerabilite.impactSecurite}\n\n`);
        }

        // ── Scénario d'attaque ───────────────────────────────────────────────
        if (this.configuration.afficherScenario && vulnerabilite.scenarioAttaque) {
            markdown.appendMarkdown(`**Scénario d'attaque**\n\n`);
            markdown.appendCodeblock(vulnerabilite.scenarioAttaque, lang);
            markdown.appendMarkdown('\n');
        }

        // ── Code vulnérable ──────────────────────────────────────────────────
        if (vulnerabilite.codeVulnerable) {
            markdown.appendMarkdown(`**Code vulnérable**\n\n`);
            markdown.appendCodeblock(vulnerabilite.codeVulnerable, lang);
            markdown.appendMarkdown('\n');
        }

        // ── Correction recommandée ───────────────────────────────────────────
        if (this.configuration.afficherCorrection && vulnerabilite.correction) {
            markdown.appendMarkdown(`**Correction recommandée**\n\n`);
            markdown.appendMarkdown(`${vulnerabilite.correction.description}\n\n`);

            // Pour crypto-faible : générer des exemples concrets adaptés au contexte
            const correctionCode = this.obtenirCodeCorrectionContextuel(vulnerabilite)
                || vulnerabilite.correction.code;
            if (correctionCode) {
                markdown.appendCodeblock(correctionCode, lang);
                markdown.appendMarkdown('\n');
            }

            // ── Actions ─────────────────────────────────────────────────────
            markdown.appendMarkdown(
                `[$(wrench) Corriger](command:sentinel.corrigerVulnerabilite?${this.encoderArgsCommande(vulnerabilite)})` +
                `&nbsp;&nbsp;[$(eye-closed) Ignorer](command:sentinel.ignorerVulnerabilite?${this.encoderArgsCommande(vulnerabilite)})\n\n`
            );

            // ── Alternatives (sous forme de liste compacte) ─────────────────
            const alternatives = this.obtenirOptionsCorrectionSupplementaires(vulnerabilite);
            if (alternatives.length > 0) {
                markdown.appendMarkdown(`**Autres approches**\n\n`);
                for (const option of alternatives.slice(0, 3)) {
                    const args = [vulnerabilite, option];
                    markdown.appendMarkdown(
                        `- [$(sparkle) ${option.description}](command:sentinel.corrigerVulnerabilite?${this.encoderArgsCommande(args)})\n`
                    );
                }
                markdown.appendMarkdown('\n');
            }
        } else {
            // Pas de correction : afficher quand même les boutons d'action
            markdown.appendMarkdown(
                `[$(eye-closed) Ignorer](command:sentinel.ignorerVulnerabilite?${this.encoderArgsCommande(vulnerabilite)})\n\n`
            );
        }
    }

    private ajouterContenuSimple(markdown: vscode.MarkdownString, vulnerabilite: Vulnerabilite): void {
        const badge = this.obtenirBadgeSeverite(vulnerabilite.severite);
        markdown.appendMarkdown(` ${badge} ${vulnerabilite.nom}\n\n`);
        markdown.appendMarkdown(`Severite: ${vulnerabilite.severite}\n\n`);
        markdown.appendMarkdown(`${vulnerabilite.message}\n\n`);

        if (vulnerabilite.correction) {
            markdown.appendMarkdown(`Correction: ${vulnerabilite.correction.description}\n\n`);
            markdown.appendMarkdown(`[Corriger automatiquement](command:sentinel.corrigerVulnerabilite?${this.encoderArgsCommande(vulnerabilite)}) | `);
            const optionsSupplementaires = this.obtenirOptionsCorrectionSupplementaires(vulnerabilite);
            if (optionsSupplementaires.length > 0) {
                const argsOption = [vulnerabilite, optionsSupplementaires[0]];
                markdown.appendMarkdown(`[Option alternative](command:sentinel.corrigerVulnerabilite?${this.encoderArgsCommande(argsOption)}) | `);
            }
            markdown.appendMarkdown(`[Ignorer](command:sentinel.ignorerVulnerabilite?${this.encoderArgsCommande(vulnerabilite)})\n\n`);
        }
    }

    private ajouterContenuCompact(markdown: vscode.MarkdownString, vulnerabilite: Vulnerabilite): void {
        const badge = this.obtenirBadgeSeverite(vulnerabilite.severite);
        markdown.appendMarkdown(`${badge} **${vulnerabilite.nom}**\n\n`);
        markdown.appendMarkdown(`${vulnerabilite.message}\n\n`);
        if (vulnerabilite.correction) {
            markdown.appendMarkdown(`[Corriger](command:sentinel.corrigerVulnerabilite?${this.encoderArgsCommande(vulnerabilite)}) | `);
        }
        markdown.appendMarkdown(`[Ignorer](command:sentinel.ignorerVulnerabilite?${this.encoderArgsCommande(vulnerabilite)})`);
    }

    private encoderArgsCommande(obj: unknown): string {
        return encodeURIComponent(JSON.stringify(obj)).replace(/\(/g, '%28').replace(/\)/g, '%29');
    }

    /**
     * Génère un code de correction concret adapté au type de vulnérabilité.
     * Retourne null si aucun exemple spécifique n'est disponible (fallback sur correction.code).
     */
    private obtenirCodeCorrectionContextuel(vulnerabilite: Vulnerabilite): string | null {
        const id = vulnerabilite.idRegle.toLowerCase();
        const msg = (vulnerabilite.message || '').toLowerCase();

        if (!id.includes('crypto-faible')) { return null; }

        // MD5/SHA-1 dans un contexte mot de passe → Argon2
        if (/md5|sha1|sha-1|ripemd/.test(msg) && /password|pwd|mdp|mot.*passe|hash.*pwd/.test(msg)) {
            return [
                `// npm install argon2`,
                `import * as argon2 from 'argon2';`,
                ``,
                `// Remplacer hashPassword :`,
                `async function hashPassword(pwd: string): Promise<string> {`,
                `  return await argon2.hash(pwd); // Argon2id — résistant GPU/ASIC`,
                `}`,
                ``,
                `// Remplacer la vérification login :`,
                `async function verifyPassword(hash: string, pwd: string): Promise<boolean> {`,
                `  return await argon2.verify(hash, pwd);`,
                `}`
            ].join('\n');
        }

        // MD5/SHA-1 hors contexte password → SHA-256
        if (/md5|sha1|sha-1|ripemd/.test(msg)) {
            return [
                `// Remplacer MD5 par SHA-256 (pour l'intégrité, pas les mots de passe) :`,
                `import crypto from 'crypto';`,
                `const hash = crypto.createHash('sha256').update(data).digest('hex');`
            ].join('\n');
        }

        // Math.random() → crypto.randomBytes
        if (/math\.random|aleatoire.*non.*cryptographique/.test(msg)) {
            return [
                `import crypto from 'crypto';`,
                ``,
                `// Remplacer Math.random() par un CSPRNG :`,
                `function generateResetToken(): string {`,
                `  return crypto.randomBytes(32).toString('hex'); // 256 bits d'entropie`,
                `}`
            ].join('\n');
        }

        // Clé RSA courte
        if (/rsa|cle.*courte|cle.*bits/.test(msg)) {
            return [
                `crypto.generateKeyPairSync('rsa', {`,
                `  modulusLength: 4096, // minimum recommandé : 2048, idéal : 4096`,
                `});`
            ].join('\n');
        }

        // AES-ECB → AES-GCM
        if (/ecb|mode.*ecb/.test(msg)) {
            return [
                `const iv = crypto.randomBytes(12); // IV aléatoire obligatoire`,
                `const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);`
            ].join('\n');
        }

        // bcrypt facteur faible
        if (/bcrypt|facteur.*faible|rounds/.test(msg)) {
            return `bcrypt.hash(password, 12); // facteur minimum recommandé : 12`;
        }

        return null;
    }

    private obtenirOptionsCorrectionSupplementaires(vulnerabilite: Vulnerabilite): Correction[] {
        const options: Correction[] = [];
        if (vulnerabilite.correctionsAlternatives && vulnerabilite.correctionsAlternatives.length > 0) {
            options.push(...vulnerabilite.correctionsAlternatives);
        }

        const id = vulnerabilite.idRegle.toLowerCase();
        if (id.includes('xss') && options.length === 0) {
            options.push(
                {
                    description: 'Option 1: textContent (sans HTML)',
                    code: 'element.textContent = contenu;',
                    type: 'remplacement'
                },
                {
                    description: 'Option 2: escapeHtml (HTML autorise et echappe)',
                    code: [
                        'function escapeHtml(str) {',
                        "  if (!str) return '';",
                        '  return str',
                        "    .replace(/&/g, '&amp;')",
                        "    .replace(/</g, '&lt;')",
                        "    .replace(/>/g, '&gt;')",
                        "    .replace(/\"/g, '&quot;')",
                        "    .replace(/'/g, '&#39;');",
                        '}',
                        '',
                        'function render(comment) {',
                        '  element.innerHTML = escapeHtml(comment);',
                        '}'
                    ].join('\n'),
                    type: 'remplacement'
                },
                {
                    description: 'Option 3: DOMPurify (HTML riche recommande)',
                    code: [
                        "const DOMPurify = require('dompurify');",
                        '',
                        'function render(comment) {',
                        '  const clean = DOMPurify.sanitize(comment);',
                        '  element.innerHTML = clean;',
                        '}'
                    ].join('\n'),
                    type: 'remplacement'
                }
            );
        }

        if ((id.includes('secrets-hardcodes') || (id.startsWith('semgrep-') && /secret|apikey|api_key|token|password/.test(id))) && options.length === 0) {
            const nomVar = this.extraireNomVariableDepuisMessage(vulnerabilite.message) || 'SECRET_VALUE';
            const nomEnv = this.formaterNomEnv(nomVar);
            options.push(
                {
                    description: 'Option 1: variable d environnement + verification',
                    code: [
                        `const ${nomVar} = process.env.${nomEnv};`,
                        '',
                        `if (!${nomVar}) {`,
                        `  console.error('ERREUR: ${nomEnv} non definie');`,
                        '  process.exit(1);',
                        '}'
                    ].join('\n'),
                    type: 'remplacement'
                },
                {
                    description: 'Option 2: gestionnaire de secrets production',
                    code: `const ${nomVar} = await secretManager.getSecret('${nomEnv.toLowerCase()}');`,
                    type: 'remplacement'
                }
            );
        }

        const vues = new Set<string>();
        return options.filter((option) => {
            const cle = `${option.description}::${option.code}`;
            if (vues.has(cle)) {
                return false;
            }
            vues.add(cle);
            return true;
        });
    }

    private extraireNomVariableDepuisMessage(message: string): string | null {
        const match = message.match(/"([A-Za-z_$][\w$]*)"/);
        if (match?.[1]) {
            return match[1];
        }
        return null;
    }

    private formaterNomEnv(nomVariable: string): string {
        return nomVariable
            .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
            .replace(/[^A-Za-z0-9]+/g, '_')
            .replace(/^_+|_+$/g, '')
            .toUpperCase();
    }

    private ajouterFooter(markdown: vscode.MarkdownString, vulnerabilite: Vulnerabilite): void {
        markdown.appendMarkdown('---\n\n');

        // Métadonnées compactes sur une seule ligne
        const lienOWASP = this.obtenirLienOWASP(vulnerabilite.idRegle);
        const parties: string[] = [`\`${vulnerabilite.idRegle}\``];
        if (lienOWASP) {
            parties.push(`[${lienOWASP.id}](${lienOWASP.url})`);
        }
        if (vulnerabilite.cvssScore !== undefined) {
            parties.push(`CVSS ${vulnerabilite.cvssScore}/10`);
        }
        markdown.appendMarkdown(`*${parties.join(' · ')}*\n`);
    }

    private obtenirLangageCode(fichier: string): string {
        const ext = fichier.split('.').pop()?.toLowerCase();
        switch (ext) {
            case 'ts':  case 'tsx': return 'typescript';
            case 'js':  case 'jsx': return 'javascript';
            case 'py':              return 'python';
            case 'java':            return 'java';
            case 'cs':              return 'csharp';
            case 'go':              return 'go';
            case 'rb':              return 'ruby';
            case 'php':             return 'php';
            case 'rs':              return 'rust';
            case 'sql':             return 'sql';
            case 'sh':              return 'shellscript';
            default:                return 'javascript';
        }
    }

    private obtenirIconeSeverite(severite: Severite): string {
        switch (severite) {
            case 'CRITIQUE': return 'error';
            case 'HAUTE':    return 'warning';
            case 'MOYENNE':  return 'info';
            case 'BASSE':    return 'circle-outline';
            default:         return 'circle-outline';
        }
    }

    private obtenirCouleurRegle(idRegle: string): string {
        const couleurs: Record<string, string> = {
            'xss': '#e74c3c',
            'injection-sql': '#8e44ad',
            'secrets-hardcodes': '#e67e22',
            'command-injection': '#c0392b',
            'path-traversal': '#16a085',
            'ssrf': '#2980b9',
            'prototype-pollution': '#d35400',
            'mongo-nosql-injection': '#27ae60',
            'prisma-raw-unsafe': '#1abc9c',
            'crypto-faible': '#f39c12',
            'prompt-injection-ia': '#9b59b6',
            'next-open-redirect': '#3498db',
            'nest-validation-manquante': '#2ecc71'
        };
        return couleurs[idRegle] ?? '#7f8c8d';
    }

    private obtenirLienOWASP(idRegle: string): { id: string; url: string } | null {
        const liens: Record<string, { id: string; url: string }> = {
            'xss': { id: 'OWASP A03:2021', url: 'https://owasp.org/Top10/A03_2021-Injection/' },
            'injection-sql': { id: 'OWASP A03:2021', url: 'https://owasp.org/Top10/A03_2021-Injection/' },
            'secrets-hardcodes': { id: 'OWASP A02:2021', url: 'https://owasp.org/Top10/A02_2021-Cryptographic_Failures/' },
            'command-injection': { id: 'OWASP A03:2021', url: 'https://owasp.org/Top10/A03_2021-Injection/' },
            'path-traversal': { id: 'OWASP A01:2021', url: 'https://owasp.org/Top10/A01_2021-Broken_Access_Control/' },
            'ssrf': { id: 'OWASP A10:2021', url: 'https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/' },
            'prototype-pollution': { id: 'OWASP A03:2021', url: 'https://owasp.org/Top10/A03_2021-Injection/' },
            'mongo-nosql-injection': { id: 'OWASP A03:2021', url: 'https://owasp.org/Top10/A03_2021-Injection/' },
            'prisma-raw-unsafe': { id: 'OWASP A03:2021', url: 'https://owasp.org/Top10/A03_2021-Injection/' },
            'crypto-faible': { id: 'OWASP A02:2021', url: 'https://owasp.org/Top10/A02_2021-Cryptographic_Failures/' },
            'prompt-injection-ia': { id: 'OWASP LLM01:2025', url: 'https://genai.owasp.org/llmrisk/llm01-prompt-injection/' },
            'next-open-redirect': { id: 'OWASP A01:2021', url: 'https://owasp.org/Top10/A01_2021-Broken_Access_Control/' },
            'nest-validation-manquante': { id: 'OWASP A03:2021', url: 'https://owasp.org/Top10/A03_2021-Injection/' }
        };
        return liens[idRegle] ?? null;
    }

    private obtenirBadgeSeverite(severite: Severite): string {
        switch (severite) {
            case 'CRITIQUE':
                return '[CRITIQUE]';
            case 'HAUTE':
                return '[HAUTE]';
            case 'MOYENNE':
                return '[MOYENNE]';
            case 'BASSE':
                return '[BASSE]';
            default:
                return '[INFO]';
        }
    }

    private obtenirCouleurSeverite(severite: Severite): string {
        switch (severite) {
            case 'CRITIQUE':
                return '#ff4444';
            case 'HAUTE':
                return '#ffaa00';
            case 'MOYENNE':
                return '#44aaff';
            case 'BASSE':
                return '#888888';
            default:
                return '#cccccc';
        }
    }

    private genererCleCache(vulnerabilite: Vulnerabilite, position: vscode.Position, uri: string): string {
        return `${uri}:${vulnerabilite.hashDetection}:${position.line}:${position.character}:${this.configuration.format}`;
    }

    private nettoyerCacheFichier(uri: vscode.Uri): void {
        const prefixe = `${uri.toString()}:`;
        for (const [cle] of this.cacheHover.entries()) {
            if (cle.startsWith(prefixe)) {
                this.cacheHover.delete(cle);
            }
        }
    }

    private chargerConfiguration(): ConfigurationHover {
        const config = vscode.workspace.getConfiguration('sentinel.hover');

        return {
            format: config.get('format', 'riche') as 'riche' | 'simple' | 'compact',
            afficherImpact: config.get('afficherImpact', true),
            afficherScenario: config.get('afficherScenario', true),
            afficherCorrection: config.get('afficherCorrection', true),
            afficherRessources: config.get('afficherRessources', true),
            maxHauteur: config.get('maxHauteur', 400),
            maxLargeur: config.get('maxLargeur', 600),
            delaiApparition: config.get('delaiApparition', 100),
            animation: config.get('animation', true)
        };
    }

    dispose(): void {
        this.vulnerabilitesParFichier.clear();
        this.cacheHover.clear();
        this.abonnementConfiguration?.dispose();
    }
}
