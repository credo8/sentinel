import * as vscode from 'vscode';
import * as fs from 'fs';
import * as path from 'path';
import * as os from 'os';
import * as childProcess from 'child_process';
import { promisify } from 'util';
import {
    Vulnerabilite,
    Severite,
    creerVulnerabilite,
    MetadonneesOWASP,
    RessourceApprentissage
} from '../types/Vulnerabilite';

const exec = promisify(childProcess.exec);
const execFile = promisify(childProcess.execFile);

interface ConfigurationSemgrep {
    enabled: boolean;
    autoInstall: boolean;
    updateRules: boolean;
    customRulesPath?: string;
    severityFilter: Severite[];
    timeout: number;
    maxMemory: number;
    additionalArgs: string[];
}

interface ResultatSemgrep {
    results: Array<{
        check_id: string;
        path: string;
        start: { line: number; col: number };
        end: { line: number; col: number };
        extra: {
            message: string;
            severity: string;
            metadata?: {
                owasp?: string[];
                cwe?: string[];
                references?: string[];
            };
            lines: string;
        };
    }>;
    errors: Array<{
        message: string;
        code: number;
    }>;
    stats: {
        okfiles: number;
        errorfiles: number;
    };
}

interface RegleSemgrepMappee {
    id: string;
    nom: string;
    description: string;
    categorie: string;
    severite: Severite;
    references: string[];
    patterns: string[];
    langages: string[];
}

interface CommandeSemgrep {
    executable: string;
    prefixArgs: string[];
}

export class ClientSemgrep {
    private configuration: ConfigurationSemgrep;
    private cacheResultats: Map<string, { resultats: ResultatSemgrep; timestamp: number }> = new Map();
    private readonly TTL_CACHE = 60000;
    private readonly dernierResultatValideParFichier = new Map<string, Vulnerabilite[]>();
    private semgrepInstalled = false;
    private semgrepVersion = '';
    private reglesMappees: Map<string, RegleSemgrepMappee> = new Map();
    private abonnementConfiguration: vscode.Disposable | undefined;
    private fichiersTemporairesActifs: Set<string> = new Set();
    private dossierTempInitialise = false;
    private readonly prefixFichierTemp = '.sentinel_temp_';
    private readonly dossierTempSemgrep = path.join(os.tmpdir(), 'sentinel-semgrep');

    private commandeSemgrep: CommandeSemgrep | null = null;
    private readonly commandesCandidates: CommandeSemgrep[] = [
        { executable: 'pysemgrep', prefixArgs: [] },
        { executable: 'semgrep', prefixArgs: [] },
        { executable: 'py', prefixArgs: ['-m', 'semgrep'] },
        { executable: 'python', prefixArgs: ['-m', 'semgrep'] }
    ];

    constructor() {
        this.configuration = this.chargerConfiguration();
        this.chargerReglesMappees();
        void this.initialiserDossierTemporaire();
        void this.nettoyerFichiersTemporairesLegacyWorkspace();
        void this.verifierInstallationSemgrep();

        this.abonnementConfiguration = vscode.workspace.onDidChangeConfiguration((e) => {
            if (e.affectsConfiguration('sentinel.semgrep')) {
                this.configuration = this.chargerConfiguration();
                this.cacheResultats.clear();
            }
        });
    }

    async analyserFichier(fichierPath: string, code?: string): Promise<Vulnerabilite[]> {
        if (!this.configuration.enabled) {
            return [];
        }

        if (!await this.estSemgrepInstalle()) {
            if (!this.configuration.autoInstall || !await this.installerSemgrep()) {
                return [];
            }
        }

        const cleCache = `${fichierPath}:${code ? hashCode(code) : 'no-code'}`;
        const cacheEntry = this.cacheResultats.get(cleCache);

        if (cacheEntry && (Date.now() - cacheEntry.timestamp) < this.TTL_CACHE) {
            const mapped = this.mapperResultats(cacheEntry.resultats, fichierPath);
            this.dernierResultatValideParFichier.set(fichierPath, mapped);
            return mapped;
        }

        try {
            const resultats = await this.executerSemgrep(fichierPath, code);
            this.cacheResultats.set(cleCache, { resultats, timestamp: Date.now() });

            if (this.cacheResultats.size > 50) {
                this.nettoyerCache();
            }

            const mapped = this.mapperResultats(resultats, fichierPath);
            this.dernierResultatValideParFichier.set(fichierPath, mapped);
            return mapped;
        } catch (erreur) {
            console.error('Erreur analyse Semgrep:', erreur);
            vscode.window.showErrorMessage(`Erreur Semgrep: ${erreur instanceof Error ? erreur.message : 'Erreur inconnue'}`);
            const fallback = this.dernierResultatValideParFichier.get(fichierPath);
            return fallback ? [...fallback] : [];
        }
    }

    async analyserProjet(
        dossierPath: string,
        progressionCallback?: (progression: number, message: string) => void
    ): Promise<Map<string, Vulnerabilite[]>> {
        if (!this.configuration.enabled) {
            return new Map();
        }

        if (!await this.estSemgrepInstalle()) {
            if (!this.configuration.autoInstall || !await this.installerSemgrep()) {
                return new Map();
            }
        }

        try {
            const args = this.construireCommande(dossierPath, true);
            progressionCallback?.(10, 'Execution de Semgrep...');

            const { stdout, stderr } = await this.executerCommandeSemgrep(args, {
                cwd: dossierPath,
                timeout: this.configuration.timeout * 1000,
                maxBuffer: this.configuration.maxMemory * 1024 * 1024
            });

            if (stderr && !this.estSortieSemgrepIgnorable(stderr)) {
                console.warn('Semgrep stderr:', stderr);
            }

            const resultats: ResultatSemgrep = JSON.parse(stdout);
            progressionCallback?.(50, 'Traitement des resultats...');

            const resultatsProjet = new Map<string, Vulnerabilite[]>();
            const groupByFile = new Map<string, ResultatSemgrep['results']>();

            for (const result of resultats.results) {
                const fichier = path.resolve(dossierPath, result.path);
                const current = groupByFile.get(fichier) || [];
                current.push(result);
                groupByFile.set(fichier, current);
            }

            let done = 0;
            const total = groupByFile.size || 1;

            for (const [fichier, data] of groupByFile.entries()) {
                const mapped = this.mapperResultats(
                    { results: data, errors: [], stats: { okfiles: 0, errorfiles: 0 } },
                    fichier
                );
                resultatsProjet.set(fichier, mapped);
                done++;
                progressionCallback?.(50 + (done / total) * 50, `Traite ${done}/${total} fichiers...`);
            }

            progressionCallback?.(100, 'Analyse terminee');
            return resultatsProjet;
        } catch (erreur) {
            console.error('Erreur analyse projet Semgrep:', erreur);
            vscode.window.showErrorMessage(`Erreur Semgrep projet: ${erreur instanceof Error ? erreur.message : 'Erreur inconnue'}`);
            return new Map();
        }
    }

    async mettreAJourRegles(): Promise<boolean> {
        if (!await this.estSemgrepInstalle()) {
            return false;
        }

        try {
            const { stderr } = await this.executerCommandeSemgrep(['--config', 'auto', '--update'], {
                timeout: 300000
            });

            if (stderr && !stderr.toLowerCase().includes('warning')) {
                console.error('Erreur mise a jour regles:', stderr);
                return false;
            }

            vscode.window.showInformationMessage('Regles Semgrep mises a jour');
            return true;
        } catch (erreur) {
            const messageErreur = erreur instanceof Error ? erreur.message : String(erreur);
            if (messageErreur.includes('No such option: --update')) {
                vscode.window.showInformationMessage(
                    'Semgrep local detecte: option --update non supportee, mise a jour ignoree.'
                );
                return true;
            }

            console.error('Erreur mise a jour regles Semgrep:', erreur);
            vscode.window.showErrorMessage(`Erreur mise a jour regles: ${erreur instanceof Error ? erreur.message : 'Erreur inconnue'}`);
            return false;
        }
    }

    async listerRegles(): Promise<RegleSemgrepMappee[]> {
        if (!await this.estSemgrepInstalle()) {
            return [];
        }

        try {
            const { stdout } = await this.executerCommandeSemgrep(['--config', 'auto', '--dump']);
            const regles = JSON.parse(stdout) as any[];
            return this.filtrerEtMapperRegles(regles);
        } catch (erreur) {
            console.error('Erreur liste regles Semgrep:', erreur);
            return [];
        }
    }

    async estSemgrepInstalle(): Promise<boolean> {
        if (this.semgrepInstalled && this.commandeSemgrep) {
            return true;
        }

        return (await this.detecterCommandeSemgrep()) !== null;
    }

    async installerSemgrep(): Promise<boolean> {
        try {
            vscode.window.showInformationMessage('Installation de Semgrep...');

            try {
                await exec('pip install semgrep');
            } catch {
                try {
                    await exec('pip3 install semgrep');
                } catch {
                    try {
                        await exec('python -m pip install semgrep');
                    } catch {
                        throw new Error('Impossible d\'installer Semgrep via pip/pip3/python -m pip');
                    }
                }
            }

            const commande = await this.detecterCommandeSemgrep(true);
            if (!commande) {
                throw new Error('Semgrep installe mais commande introuvable dans PATH');
            }

            vscode.window.showInformationMessage(`Semgrep ${this.semgrepVersion} installe`);

            if (this.configuration.updateRules) {
                await this.mettreAJourRegles();
            }

            return true;
        } catch (erreur) {
            console.error('Erreur installation Semgrep:', erreur);
            vscode.window.showErrorMessage(`Echec installation Semgrep: ${erreur instanceof Error ? erreur.message : 'Erreur inconnue'}`);
            return false;
        }
    }

    obtenirVersionSemgrep(): string {
        return this.semgrepVersion;
    }

    obtenirConfiguration(): ConfigurationSemgrep {
        return { ...this.configuration };
    }

    mettreAJourConfiguration(configuration: Partial<ConfigurationSemgrep>): void {
        this.configuration = { ...this.configuration, ...configuration };
        this.cacheResultats.clear();
    }

    nettoyerCache(): void {
        const now = Date.now();
        for (const [cle, valeur] of this.cacheResultats.entries()) {
            if (now - valeur.timestamp > this.TTL_CACHE) {
                this.cacheResultats.delete(cle);
            }
        }
    }

    dispose(): void {
        this.cacheResultats.clear();
        this.reglesMappees.clear();
        this.abonnementConfiguration?.dispose();
        for (const fichierTemporaire of this.fichiersTemporairesActifs) {
            fs.promises.unlink(fichierTemporaire).catch(() => undefined);
        }
        this.fichiersTemporairesActifs.clear();
    }

    private async executerSemgrep(fichierPath: string, code?: string): Promise<ResultatSemgrep> {
        let fichierATraiter = fichierPath;
        let fichierTemporaire: string | undefined;

        if (code !== undefined) {
            fichierTemporaire = await this.creerFichierTemporaire(fichierPath, code);
            fichierATraiter = fichierTemporaire;
        }

        try {
            const args = this.construireCommande(fichierATraiter);
            const { stdout, stderr } = await this.executerCommandeSemgrep(args, {
                timeout: this.configuration.timeout * 1000,
                maxBuffer: this.configuration.maxMemory * 1024 * 1024
            });

            if (stderr && !this.estSortieSemgrepIgnorable(stderr)) {
                console.warn('Semgrep stderr:', stderr);
            }

            return JSON.parse(stdout) as ResultatSemgrep;
        } finally {
            await this.supprimerFichierTemporaire(fichierTemporaire);
        }
    }

    private construireCommande(cible: string, estProjet = false): string[] {
        const args: string[] = ['--config', 'auto', '--json', '--quiet', '--no-error'];

        const severitesSemgrep = this.convertirSeveritesSemgrep(this.configuration.severityFilter);
        for (const severite of severitesSemgrep) {
            args.push('--severity', severite);
        }

        if (this.configuration.customRulesPath) {
            args.push('--config', this.configuration.customRulesPath);
        }

        args.push(...this.configuration.additionalArgs);
        args.push(cible);

        if (estProjet) {
            args.push('--use-git-ignore');
        }

        return args;
    }

    private convertirSeveritesSemgrep(severitesSentinel: Severite[]): string[] {
        if (severitesSentinel.length === 0) {
            return [];
        }

        const mapping: Record<Severite, string> = {
            CRITIQUE: 'ERROR',
            HAUTE: 'WARNING',
            MOYENNE: 'INFO',
            BASSE: 'INFO'
        };

        const uniques = new Set<string>();
        for (const severite of severitesSentinel) {
            const mapped = mapping[severite];
            if (mapped) {
                uniques.add(mapped);
            }
        }

        return Array.from(uniques);
    }

    private mapperResultats(resultats: ResultatSemgrep, fichierPath: string): Vulnerabilite[] {
        const vulns: Vulnerabilite[] = [];

        for (const result of resultats.results) {
            const severite = this.mapperSeveriteSemgrep(result.extra.severity);
            if (!this.filtrerParSeverite(severite)) {
                continue;
            }

            const regle = this.reglesMappees.get(result.check_id) || this.mapperRegleInconnue(result.check_id);
            vulns.push(this.creerVulnerabiliteFromResult(result, regle, fichierPath, severite));
        }

        return vulns;
    }

    private mapperSeveriteSemgrep(severiteSemgrep: string): Severite {
        const map: Record<string, Severite> = {
            ERROR: 'CRITIQUE',
            WARNING: 'HAUTE',
            INFO: 'MOYENNE',
            LOW: 'BASSE'
        };

        return map[severiteSemgrep.toUpperCase()] || 'MOYENNE';
    }

    private mapperRegleInconnue(checkId: string): RegleSemgrepMappee {
        return {
            id: checkId,
            nom: `Semgrep: ${checkId}`,
            description: 'Regle Semgrep non mappee',
            categorie: 'Divers',
            severite: 'MOYENNE',
            references: [],
            patterns: [],
            langages: []
        };
    }

    private creerVulnerabiliteFromResult(
        result: ResultatSemgrep['results'][0],
        regle: RegleSemgrepMappee,
        fichierPath: string,
        severite: Severite
    ): Vulnerabilite {
        let metadonneesOWASP: MetadonneesOWASP | undefined;
        const owasp = result.extra.metadata?.owasp?.[0];
        if (owasp) {
            metadonneesOWASP = {
                idOWASP: owasp,
                categorieOWASP: this.mapperCategorieOWASP(owasp),
                titreOWASP: regle.nom,
                descriptionOWASP: result.extra.message,
                impactPotentiel: 'Impact securite non specifie',
                vecteurAttaque: 'Vecteur attaque non specifie',
                contreMesures: ['Consulter la documentation Semgrep']
            };
        }

        const ressources: RessourceApprentissage[] = (result.extra.metadata?.references || []).slice(0, 3).map((url) => ({
            titre: `Reference: ${url.substring(0, 60)}`,
            url,
            type: 'documentation'
        }));

        const vuln = creerVulnerabilite({
            idRegle: `semgrep-${regle.id}`,
            nom: regle.nom,
            categorie: regle.categorie,
            severite,
            confidence: 70,
            fichier: fichierPath,
            ligne: result.start.line,
            colonne: Math.max(0, result.start.col - 1),
            endLigne: result.end.line,
            endColonne: Math.max(0, result.end.col - 1),
            message: result.extra.message,
            descriptionDetaillee: this.genererDescriptionSemgrep(regle, result),
            impactSecurite: this.genererImpactSemgrep(regle, result),
            scenarioAttaque: this.genererScenarioSemgrep(regle, result),
            codeVulnerable: result.extra.lines,
            metadonneesOWASP,
            ressources: ressources.length > 0 ? ressources : undefined,
            complexiteExploitation: 'MOYENNE',
            impactMetier: 'MOYEN'
        });

        vuln.correction = this.genererCorrectionSemgrep(regle, result);

        return vuln;
    }

    private genererDescriptionSemgrep(
        regle: RegleSemgrepMappee,
        result: ResultatSemgrep['results'][0]
    ): string {
        if (regle.description && regle.description.trim().length > 0) {
            return regle.description;
        }
        return `Detection Semgrep: ${result.extra.message}`;
    }

    private genererImpactSemgrep(
        regle: RegleSemgrepMappee,
        result: ResultatSemgrep['results'][0]
    ): string {
        const id = `${regle.id} ${result.check_id}`.toLowerCase();
        if (id.includes('xss') || id.includes('eval')) {
            return 'Execution de code dans le navigateur ou execution dynamique non maitrisee.';
        }
        if (id.includes('sql') || id.includes('injection')) {
            return 'Manipulation de requetes et acces non autorise aux donnees.';
        }
        if (id.includes('secret') || id.includes('password') || id.includes('apikey')) {
            return 'Exposition de secrets et compromission potentielle de services tiers.';
        }
        if (id.includes('path') || id.includes('traversal')) {
            return 'Lecture/ecriture de fichiers hors perimetre autorise.';
        }
        if (id.includes('command') || id.includes('exec')) {
            return 'Execution de commandes systeme arbitraires.';
        }
        if (id.includes('ssrf') || id.includes('request') || id.includes('url')) {
            return 'Requetes serveur forcees vers des cibles internes/sensibles.';
        }
        return 'Vulnerabilite detectee par Semgrep.';
    }

    private genererScenarioSemgrep(
        regle: RegleSemgrepMappee,
        result: ResultatSemgrep['results'][0]
    ): string {
        const id = `${regle.id} ${result.check_id}`.toLowerCase();
        if (id.includes('eval')) {
            return 'Un attaquant controle expression et fait executer du code via eval(...).';
        }
        if (id.includes('xss')) {
            return 'Un input utilisateur injecte du HTML/JS execute dans le navigateur.';
        }
        if (id.includes('sql') || id.includes('injection')) {
            return 'Un parametre utilisateur modifie la requete SQL (ex: OR 1=1).';
        }
        if (id.includes('secret')) {
            return 'Un secret committe est reutilise pour acceder a une API/infra.';
        }
        if (id.includes('path') || id.includes('traversal')) {
            return 'Une entree ../ permet d acceder a un fichier sensible.';
        }
        if (id.includes('command')) {
            return 'Une payload shell est injectee dans une commande systeme.';
        }
        if (id.includes('ssrf')) {
            return 'Une URL utilisateur force le serveur a contacter une cible interne.';
        }
        return 'Scenario specifique non documente par la regle Semgrep.';
    }

    private genererCorrectionSemgrep(
        regle: RegleSemgrepMappee,
        result: ResultatSemgrep['results'][0]
    ): { description: string; code: string; type: 'remplacement' | 'insertion' | 'suppression' } {
        const id = `${regle.id} ${result.check_id} ${result.extra.message}`.toLowerCase();
        const ligne = result.extra.lines || '';
        if (id.includes('eval')) {
            return {
                description: 'Supprimer eval() et utiliser un evaluateur borne/whitelist.',
                code: '// Remplacer eval(...) par une logique explicite a base de liste blanche d operations',
                type: 'remplacement'
            };
        }
        if (id.includes('xss')) {
            return {
                description: 'Echapper/sanitizer le contenu avant rendu DOM.',
                code: this.correctionXssDepuisLigne(ligne),
                type: 'remplacement'
            };
        }
        if (id.includes('sql') || id.includes('injection')) {
            return {
                description: 'Utiliser requetes parametrees/placeholders.',
                code: this.correctionSqlDepuisLigne(ligne),
                type: 'remplacement'
            };
        }
        if (id.includes('secret')) {
            const match = ligne.match(/\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=/);
            const nomVar = match?.[1] || 'API_KEY';
            return {
                description: 'Deplacer secret vers variable d environnement.',
                code: `const ${nomVar} = process.env.${nomVar.toUpperCase()};`,
                type: 'remplacement'
            };
        }
        return {
            description: 'Adapter le code selon la recommandation de la regle Semgrep.',
            code: '// Correction a adapter selon le contexte du projet',
            type: 'remplacement'
        };
    }

    private correctionXssDepuisLigne(ligne: string): string {
        const match = ligne.match(/([\w$.]+)\.innerHTML\s*=\s*([^;]+);?/);
        if (match) {
            return `${match[1]}.textContent = ${match[2].trim()};`;
        }
        return 'element.textContent = userInput;';
    }

    private correctionSqlDepuisLigne(_ligne: string): string {
        return "db.query('SELECT * FROM users WHERE id = ?', [userId]);";
    }

    private mapperCategorieOWASP(idOWASP: string): string {
        const mapping: Record<string, string> = {
            A01: 'Controle acces defaillant',
            A02: 'Defaillances cryptographiques',
            A03: 'Injection',
            A04: 'Conception non securisee',
            A05: 'Configuration securite incorrecte',
            A06: 'Composants vulnerables',
            A07: 'Authentification defaillante',
            A08: 'Integrite donnees/logiciels',
            A09: 'Journalisation et surveillance',
            A10: 'SSRF'
        };

        return mapping[idOWASP.substring(0, 3)] || 'Inconnue';
    }

    private filtrerParSeverite(severite: Severite): boolean {
        return this.configuration.severityFilter.length === 0 || this.configuration.severityFilter.includes(severite);
    }

    private chargerReglesMappees(): void {
        const reglesPredefinies: RegleSemgrepMappee[] = [
            {
                id: 'sql-injection',
                nom: 'Injection SQL',
                description: 'Detecte les injections SQL',
                categorie: 'Injection',
                severite: 'CRITIQUE',
                references: ['https://owasp.org/www-community/attacks/SQL_Injection'],
                patterns: ['query.*\\+.*', 'execute.*\\+.*'],
                langages: ['javascript', 'typescript', 'python', 'java']
            },
            {
                id: 'xss',
                nom: 'Cross-Site Scripting (XSS)',
                description: 'Detecte les vulnerabilites XSS',
                categorie: 'XSS',
                severite: 'HAUTE',
                references: ['https://owasp.org/www-community/attacks/xss/'],
                patterns: ['innerHTML.*=', 'document.write'],
                langages: ['javascript', 'typescript']
            }
        ];

        for (const regle of reglesPredefinies) {
            this.reglesMappees.set(regle.id, regle);
        }
    }

    private filtrerEtMapperRegles(reglesSemgrep: any[]): RegleSemgrepMappee[] {
        return reglesSemgrep
            .filter((regle) => regle.id && regle.message)
            .map((regle) => ({
                id: regle.id,
                nom: (regle.message as string).split('\n')[0] || regle.id,
                description: regle.message,
                categorie: this.determinerCategorie(regle),
                severite: this.mapperSeveriteSemgrep(regle.severity || 'INFO'),
                references: regle.metadata?.references || [],
                patterns: regle.patterns || [],
                langages: regle.languages || []
            }));
    }

    private determinerCategorie(regle: any): string {
        const id = String(regle.id || '').toLowerCase();

        if (id.includes('sql') || id.includes('injection')) {
            return 'Injection';
        }
        if (id.includes('xss') || id.includes('cross-site')) {
            return 'XSS';
        }
        if (id.includes('path') || id.includes('traversal')) {
            return 'Acces non autorise';
        }
        if (id.includes('secret') || id.includes('password') || id.includes('key')) {
            return 'Sensibles';
        }
        if (id.includes('crypto') || id.includes('hash') || id.includes('encrypt')) {
            return 'Cryptographie';
        }

        return 'Divers';
    }

    private chargerConfiguration(): ConfigurationSemgrep {
        const config = vscode.workspace.getConfiguration('sentinel.semgrep');

        return {
            enabled: config.get('enabled', true),
            autoInstall: config.get('autoInstall', true),
            updateRules: config.get('updateRules', true),
            customRulesPath: config.get('customRulesPath'),
            severityFilter: config.get('severityFilter', ['CRITIQUE', 'HAUTE', 'MOYENNE']),
            timeout: config.get('timeout', 30),
            maxMemory: config.get('maxMemory', 4096),
            additionalArgs: config.get('additionalArgs', [])
        };
    }

    private async verifierInstallationSemgrep(): Promise<void> {
        this.semgrepInstalled = await this.estSemgrepInstalle();
    }

    private async detecterCommandeSemgrep(force = false): Promise<CommandeSemgrep | null> {
        if (!force && this.commandeSemgrep) {
            return this.commandeSemgrep;
        }

        const candidates = await this.obtenirCommandesCandidates();

        for (const candidate of candidates) {
            try {
                const { stdout } = await execFile(candidate.executable, [...candidate.prefixArgs, '--version'], {
                    timeout: 10000
                });

                this.commandeSemgrep = candidate;
                this.semgrepInstalled = true;
                this.semgrepVersion = stdout.trim();
                return candidate;
            } catch {
                continue;
            }
        }

        this.commandeSemgrep = null;
        this.semgrepInstalled = false;
        return null;
    }

    private async obtenirCommandesCandidates(): Promise<CommandeSemgrep[]> {
        const candidates: CommandeSemgrep[] = [...this.commandesCandidates];
        const executablesAbsolus = await this.detecterExecutablesSemgrepPython();

        for (const executable of executablesAbsolus) {
            candidates.push({ executable, prefixArgs: [] });
        }

        return candidates;
    }

    private async detecterExecutablesSemgrepPython(): Promise<string[]> {
        const scriptsDetectes = new Set<string>();
        const commandesPython = ['py', 'python'];

        for (const cmd of commandesPython) {
            try {
                const { stdout } = await exec(`${cmd} -m pip show semgrep`);
                const locationLine = stdout
                    .split(/\r?\n/)
                    .find((line) => line.toLowerCase().startsWith('location:'));

                if (!locationLine) {
                    continue;
                }

                const location = locationLine.split(':').slice(1).join(':').trim();
                if (!location) {
                    continue;
                }

                const scriptsDir = path.resolve(location, '..', 'Scripts');
                const pysemgrepExe = path.join(scriptsDir, 'pysemgrep.exe');
                const pysemgrepCmd = path.join(scriptsDir, 'pysemgrep.cmd');
                const semgrepExe = path.join(scriptsDir, 'semgrep.exe');
                const semgrepCmd = path.join(scriptsDir, 'semgrep.cmd');

                if (fs.existsSync(pysemgrepExe)) {
                    scriptsDetectes.add(pysemgrepExe);
                }
                if (fs.existsSync(pysemgrepCmd)) {
                    scriptsDetectes.add(pysemgrepCmd);
                }
                if (fs.existsSync(semgrepExe)) {
                    scriptsDetectes.add(semgrepExe);
                }
                if (fs.existsSync(semgrepCmd)) {
                    scriptsDetectes.add(semgrepCmd);
                }
            } catch {
                continue;
            }
        }

        return Array.from(scriptsDetectes);
    }

    private async executerCommandeSemgrep(
        args: string[],
        options?: childProcess.ExecFileOptions
    ): Promise<{ stdout: string; stderr: string }> {
        const commande = await this.detecterCommandeSemgrep();
        if (!commande) {
            throw new Error('Semgrep introuvable. Installez-le puis redemarrez VS Code.');
        }

        try {
            const result = await execFile(commande.executable, [...commande.prefixArgs, ...args], {
                ...options,
                env: {
                    ...process.env,
                    ...(options?.env ?? {}),
                    PYTHONUTF8: '1',
                    PYTHONIOENCODING: 'utf-8'
                }
            });
            return {
                stdout: typeof result.stdout === 'string' ? result.stdout : result.stdout.toString('utf8'),
                stderr: typeof result.stderr === 'string' ? result.stderr : result.stderr.toString('utf8')
            };
        } catch (erreur: any) {
            const stdout = typeof erreur?.stdout === 'string'
                ? erreur.stdout
                : (erreur?.stdout ? erreur.stdout.toString('utf8') : '');
            const stderr = typeof erreur?.stderr === 'string'
                ? erreur.stderr
                : (erreur?.stderr ? erreur.stderr.toString('utf8') : '');

            // Semgrep peut retourner un code non-zero tout en produisant un JSON valide sur stdout.
            if (stdout && stdout.trim().length > 0) {
                return { stdout, stderr };
            }

            const message = erreur instanceof Error ? erreur.message : String(erreur);
            throw new Error(stderr || message || 'Execution Semgrep echouee');
        }
    }

    private estSortieSemgrepIgnorable(stderr: string): boolean {
        const sortie = stderr
            .replace(/\u001b\[[0-9;]*m/g, '')
            .trim();
        if (!sortie) {
            return true;
        }

        const sortieMinuscule = sortie.toLowerCase();
        const marqueursErreur = [
            'error:',
            'traceback',
            'exception',
            'failed',
            'invalid value for'
        ];

        if (marqueursErreur.some((marqueur) => sortieMinuscule.includes(marqueur))) {
            return false;
        }

        const marqueursInfo = [
            'scan status',
            'scan summary',
            'scanning ',
            'findings:',
            'rules run:',
            'targets scanned:',
            'parsed lines:',
            'ran ',
            'need more rules?',
            'if semgrep missed a finding'
        ];

        if (marqueursInfo.some((marqueur) => sortieMinuscule.includes(marqueur))) {
            return true;
        }

        // Semgrep écrit souvent des informations de progression dans stderr sans caractère bloquant.
        return true;
    }

    private async initialiserDossierTemporaire(): Promise<void> {
        if (this.dossierTempInitialise) {
            return;
        }

        await fs.promises.mkdir(this.dossierTempSemgrep, { recursive: true });
        await this.nettoyerFichiersTemporairesDansDossier(this.dossierTempSemgrep, 12 * 60 * 60 * 1000);
        this.dossierTempInitialise = true;
    }

    private async nettoyerFichiersTemporairesLegacyWorkspace(): Promise<void> {
        const workspaces = vscode.workspace.workspaceFolders || [];
        for (const workspace of workspaces) {
            await this.nettoyerFichiersTemporairesDansDossier(workspace.uri.fsPath, 12 * 60 * 60 * 1000);
        }
    }

    private async nettoyerFichiersTemporairesDansDossier(dossier: string, maxAgeMs: number): Promise<void> {
        try {
            const entrees = await fs.promises.readdir(dossier, { withFileTypes: true });
            const maintenant = Date.now();

            for (const entree of entrees) {
                if (!entree.isFile() || !entree.name.startsWith(this.prefixFichierTemp)) {
                    continue;
                }

                const cheminEntree = path.join(dossier, entree.name);
                const stats = await fs.promises.stat(cheminEntree).catch(() => null);
                if (!stats) {
                    continue;
                }

                if (maintenant - stats.mtimeMs >= maxAgeMs) {
                    await fs.promises.unlink(cheminEntree).catch(() => undefined);
                }
            }
        } catch {
            // Pas bloquant
        }
    }

    private async creerFichierTemporaire(fichierOriginal: string, contenu: string): Promise<string> {
        await this.initialiserDossierTemporaire();

        const extension = path.extname(fichierOriginal) || '.txt';
        const base = path.basename(fichierOriginal, extension);
        const nomFichier = `${this.prefixFichierTemp}${Date.now()}_${base}${extension}`;
        const fichierTemporaire = path.join(this.dossierTempSemgrep, nomFichier);

        await fs.promises.writeFile(fichierTemporaire, contenu, 'utf8');
        this.fichiersTemporairesActifs.add(fichierTemporaire);
        return fichierTemporaire;
    }

    private async supprimerFichierTemporaire(fichierTemporaire?: string): Promise<void> {
        if (!fichierTemporaire) {
            return;
        }

        this.fichiersTemporairesActifs.delete(fichierTemporaire);
        await fs.promises.unlink(fichierTemporaire).catch(() => undefined);
    }
}

function hashCode(value: string): number {
    let hash = 0;
    for (let i = 0; i < value.length; i++) {
        const char = value.charCodeAt(i);
        hash = ((hash << 5) - hash) + char;
        hash = hash & hash;
    }
    return hash;
}
