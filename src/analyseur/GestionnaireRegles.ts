import * as vscode from 'vscode';
import * as fs from 'fs';
import * as path from 'path';
import { 
    RegleSecurite, 
    Vulnerabilite, 
    ConfigurationRegle,
    ContexteAnalyse,
    Severite
} from '../types/Vulnerabilite';
import { NoeudAvecContexte } from './ParseurAST';
import { regleInjectionSQL } from '../regles/InjectionSQL';
import { regleXSS } from '../regles/XSS';
import { regleSecretsHardcodes } from '../regles/SecretsHardcodes';
import { reglePathTraversal } from '../regles/PathTraversal';
import { regleCommandInjection } from '../regles/CommandInjection';
import { regleSSRF } from '../regles/SSRF';
import { reglePrototypePollution } from '../regles/PrototypePollution';
import { regleCryptoFaible } from '../regles/CryptoFaible';
import { reglePromptInjectionIA } from '../regles/PromptInjectionIA';
import { reglePrismaRawUnsafe } from '../regles/PrismaRawUnsafe';
import { regleMongoNoSqlInjection } from '../regles/MongoNoSqlInjection';
import { regleNextOpenRedirect } from '../regles/NextOpenRedirect';
import { regleNestValidationManquante } from '../regles/NestValidationManquante';

declare const __non_webpack_require__: NodeJS.Require | undefined;

/**
 * evenements emis par le gestionnaire de regles
 */
export interface EvenementsGestionnaireRegles {
    'regle-chargee': { regle: RegleSecurite };
    'regle-desactivee': { idRegle: string };
    'regle-activee': { idRegle: string };
    'erreur-regle': { idRegle: string; erreur: Error };
}

/**
 * Statistiques d'execution des regles
 */
export interface StatistiquesRegle {
    idRegle: string;
    executions: number;
    vulnerabilitesTrouvees: number;
    tempsExecutionTotal: number;
    tempsExecutionMoyen: number;
    dernierExecution?: Date;
    erreurs: number;
}

/**
 * Gestionnaire central des regles de securite
 * Enregistre, charge, et excute les regles de detection
 */
export class GestionnaireRegles {
    private regles: Map<string, RegleSecurite> = new Map();
    private configurations: Map<string, ConfigurationRegle> = new Map();
    private statistiques: Map<string, StatistiquesRegle> = new Map();
    private reglesParCategorie: Map<string, Set<string>> = new Map();
    private ecouteurs: Map<keyof EvenementsGestionnaireRegles, Function[]> = new Map();
    
    // Regles integrees (seront chargees depuis le dossier regles/)
    private reglesIntegrees = [
        'injection-sql',
        'xss',
        'secrets-hardcodes',
        'path-traversal',
        'command-injection',
        'ssrf',
        'prototype-pollution',
        'crypto-faible',
        'prompt-injection-ia',
        'prisma-raw-unsafe',
        'mongo-nosql-injection',
        'next-open-redirect',
        'nest-validation-manquante'
    ];

    constructor() {
        this.initialiserConfigurationsParDefaut();
        void this.chargerReglesIntegrees();
    }

    /**
     * Enregistre une nouvelle regle de securite
     */
    enregistrerRegle(regle: RegleSecurite): void {
        if (this.regles.has(regle.id)) {
            console.warn(`Regle ${regle.id} deja enregistre, ecrasement...`);
        }

        this.regles.set(regle.id, regle);
        
        // Indexer par categorie
        if (!this.reglesParCategorie.has(regle.categorie)) {
            this.reglesParCategorie.set(regle.categorie, new Set());
        }
        this.reglesParCategorie.get(regle.categorie)!.add(regle.id);
        
        // Initialiser les statistiques
        this.statistiques.set(regle.id, {
            idRegle: regle.id,
            executions: 0,
            vulnerabilitesTrouvees: 0,
            tempsExecutionTotal: 0,
            tempsExecutionMoyen: 0,
            erreurs: 0
        });

        // emettre l'evenement
        this.emettreEvenement('regle-chargee', { regle });

        console.log(`Regle enregistre: ${regle.nom} (${regle.id})`);
    }

    /**
     * Excute toutes les regles actives sur un nÃƒÆ’Ã‚Â¯Ãƒâ€šÃ‚Â¿Ãƒâ€šÃ‚Â½ud AST
     */
    executerReglesSurNoeud(
        noeud: any,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): Vulnerabilite[] {
        const vulnerabilites: Vulnerabilite[] = [];
        const reglesActives = this.obtenirReglesActivesObjets();

        for (const regle of reglesActives) {
            const debutExecution = Date.now();

            try {
                const resultats = regle.analyser(noeud, contexteNoeud, contexteAnalyse);
                
                if (resultats && resultats.length > 0) {
                    vulnerabilites.push(...resultats);
                    
                    // Mettre a jour les statistiques
                    const stats = this.statistiques.get(regle.id)!;
                    stats.vulnerabilitesTrouvees += resultats.length;
                }
            } catch (erreur) {
                console.error(`Erreur execution regle ${regle.id}:`, erreur);
                
                const stats = this.statistiques.get(regle.id)!;
                stats.erreurs++;
                
                this.emettreEvenement('erreur-regle', { 
                    idRegle: regle.id, 
                    erreur: erreur instanceof Error ? erreur : new Error(String(erreur))
                });
            } finally {
                const tempsExecution = Date.now() - debutExecution;
                const stats = this.statistiques.get(regle.id)!;
                
                stats.executions++;
                stats.tempsExecutionTotal += tempsExecution;
                stats.tempsExecutionMoyen = stats.tempsExecutionTotal / stats.executions;
                stats.dernierExecution = new Date();
                
            }
        }

        return vulnerabilites;
    }

    /**
     * Active une regle specifique
     */
    activerRegle(idRegle: string): boolean {
        if (!this.regles.has(idRegle)) {
            console.warn(`Regle ${idRegle} non trouvee`);
            return false;
        }

        const config = this.configurations.get(idRegle) || this.creerConfigurationParDefaut(idRegle);
        config.active = true;
        this.configurations.set(idRegle, config);

        // Sauvegarder la configuration
        this.sauvegarderConfiguration();

        this.emettreEvenement('regle-activee', { idRegle });
        return true;
    }

    /**
     * Dsactive une regle specifique
     */
    desactiverRegle(idRegle: string): boolean {
        if (!this.regles.has(idRegle)) {
            return false;
        }

        const config = this.configurations.get(idRegle);
        if (config) {
            config.active = false;
            this.configurations.set(idRegle, config);
            
            // Sauvegarder la configuration
            this.sauvegarderConfiguration();
        }

        this.emettreEvenement('regle-desactivee', { idRegle });
        return true;
    }

    /**
     * Active plusieurs regles à la fois
     */
    activerRegles(idsRegles: string[]): void {
        for (const idRegle of idsRegles) {
            this.activerRegle(idRegle);
        }
    }

    /**
     * Obtient la liste des IDs des regles actives
     */
    obtenirReglesActives(): string[] {
        const reglesActives: string[] = [];
        
        for (const [idRegle, regle] of this.regles.entries()) {
            const config = this.configurations.get(idRegle);
            // Une regle est active si:
            // 1. Elle a une configuration avec active=true, OU
            // 2. Elle n'a pas de configuration (active par defaut)
            if (!config || config.active !== false) {
                reglesActives.push(idRegle);
            }
        }
        
        return reglesActives;
    }

    /**
     * Obtient les objets des regles actives
     */
    obtenirReglesActivesObjets(): RegleSecurite[] {
        const reglesActives = this.obtenirReglesActives();
        return reglesActives
            .map(id => this.regles.get(id))
            .filter((regle): regle is RegleSecurite => regle !== undefined);
    }

    /**
     * Obtient toutes les regles enregistres
     */
    obtenirToutesRegles(): RegleSecurite[] {
        return Array.from(this.regles.values());
    }

    /**
     * Obtient une regle specifique par son ID
     */
    obtenirRegle(idRegle: string): RegleSecurite | undefined {
        return this.regles.get(idRegle);
    }

    /**
     * Obtient les regles par categorie
     */
    obtenirReglesParCategorie(categorie: string): RegleSecurite[] {
        const idsRegles = this.reglesParCategorie.get(categorie);
        if (!idsRegles) {
            return [];
        }
        
        return Array.from(idsRegles)
            .map(id => this.regles.get(id))
            .filter((regle): regle is RegleSecurite => regle !== undefined);
    }

    /**
     * Obtient toutes les categories disponibles
     */
    obtenirCategories(): string[] {
        return Array.from(this.reglesParCategorie.keys());
    }

    /**
     * Obtient la configuration d'une regle
     */
    obtenirConfigurationRegle(idRegle: string): ConfigurationRegle | undefined {
        return this.configurations.get(idRegle);
    }

    /**
     * Met a jour la configuration d'une regle
     */
    mettreAJourConfigurationRegle(idRegle: string, configuration: Partial<ConfigurationRegle>): void {
        const configExistante = this.configurations.get(idRegle);
        const nouvelleConfig: ConfigurationRegle = {
            ...(configExistante || this.creerConfigurationParDefaut(idRegle)),
            ...configuration
        };
        
        this.configurations.set(idRegle, nouvelleConfig);
        this.sauvegarderConfiguration();
    }

    /**
     * Obtient les statistiques d'execution
     */
    obtenirStatistiques(): Map<string, StatistiquesRegle> {
        return new Map(this.statistiques);
    }

    /**
     * Obtient les statistiques d'une regle specifique
     */
    obtenirStatistiquesRegle(idRegle: string): StatistiquesRegle | undefined {
        return this.statistiques.get(idRegle);
    }

    /**
     * Rinitialise les statistiques
     */
    reinitialiserStatistiques(): void {
        for (const [idRegle, stats] of this.statistiques.entries()) {
            this.statistiques.set(idRegle, {
                ...stats,
                executions: 0,
                vulnerabilitesTrouvees: 0,
                tempsExecutionTotal: 0,
                tempsExecutionMoyen: 0,
                erreurs: 0
            });
        }
    }

    /**
     * Ajoute un ecouteur d'evenements
     */
    ajouterEcouteur<K extends keyof EvenementsGestionnaireRegles>(
        evenement: K,
        callback: (data: EvenementsGestionnaireRegles[K]) => void
    ): void {
        if (!this.ecouteurs.has(evenement)) {
            this.ecouteurs.set(evenement, []);
        }
        this.ecouteurs.get(evenement)!.push(callback);
    }

    /**
     * Supprime un ecouteur d'evenements
     */
    supprimerEcouteur<K extends keyof EvenementsGestionnaireRegles>(
        evenement: K,
        callback: (data: EvenementsGestionnaireRegles[K]) => void
    ): void {
        const callbacks = this.ecouteurs.get(evenement);
        if (callbacks) {
            const index = callbacks.indexOf(callback);
            if (index > -1) {
                callbacks.splice(index, 1);
            }
        }
    }

    /**
     * Charge les regles depuis un dossier
     */
    async chargerReglesDepuisDossier(cheminDossier: string): Promise<void> {
        try {
            const dossierAbsolu = this.resoudreCheminRegles(cheminDossier);
            if (!fs.existsSync(dossierAbsolu) || !fs.statSync(dossierAbsolu).isDirectory()) {
                console.warn(`Dossier de regles externes introuvable: ${dossierAbsolu}`);
                return;
            }

            const fichiersRegles = this.listerFichiersRegles(dossierAbsolu);
            let compteur = 0;

            for (const fichierRegle of fichiersRegles) {
                const regles = await this.chargerReglesDepuisModule(fichierRegle);
                for (const regle of regles) {
                    const validation = this.validerRegle(regle);
                    if (!validation.valide) {
                        console.error(`Regle externe invalide (${fichierRegle}):`, validation.erreurs);
                        continue;
                    }
                    this.enregistrerRegle(regle);
                    compteur++;
                }
            }

            console.log(`Regles externes chargees: ${compteur} depuis ${dossierAbsolu}`);
        } catch (erreur) {
            console.error(`Erreur chargement regles depuis ${cheminDossier}:`, erreur);
        }
    }

    /**
     * Valide qu'une regle est bien formee
     */
    private validerRegle(regle: RegleSecurite): { valide: boolean; erreurs: string[] } {
        const erreurs: string[] = [];

        if (!regle.id || regle.id.trim() === '') {
            erreurs.push('L\'ID de la regle est requis');
        }

        if (!regle.nom || regle.nom.trim() === '') {
            erreurs.push('Le nom de la regle est requis');
        }

        if (!regle.categorie || regle.categorie.trim() === '') {
            erreurs.push('La categorie de la regle est requise');
        }

        if (!regle.analyser || typeof regle.analyser !== 'function') {
            erreurs.push('La methode analyser est requise');
        }

        if (!regle.genererCorrection || typeof regle.genererCorrection !== 'function') {
            erreurs.push('La methode genererCorrection est requise');
        }

        // Valider la severite
        const severitesValides: Severite[] = ['CRITIQUE', 'HAUTE', 'MOYENNE', 'BASSE'];
        if (!severitesValides.includes(regle.severiteParDefaut)) {
            erreurs.push(`Severite invalide. Doit etre l'un de: ${severitesValides.join(', ')}`);
        }

        return {
            valide: erreurs.length === 0,
            erreurs
        };
    }

    /**
     * Initialise les configurations par defaut
     */
    private initialiserConfigurationsParDefaut(): void {
        // Configuration par defaut pour les regles integrees
        const configParDefaut: ConfigurationRegle = {
            id: '',
            active: true,
            parametres: {},
            exclusions: {
                fichiers: [],
                motifs: [],
                commentaires: []
            }
        };

        for (const idRegle of this.reglesIntegrees) {
            this.configurations.set(idRegle, {
                ...configParDefaut,
                id: idRegle
            });
        }

        // Charger la configuration sauvegarde si elle existe
        this.chargerConfiguration();
    }

    /**
     * Charge les regles integrees
     */
    private async chargerReglesIntegrees(): Promise<void> {
        console.log('Chargement des regles integrees...');
        const reglesReelles: RegleSecurite[] = [
            regleInjectionSQL,
            regleXSS,
            regleSecretsHardcodes,
            reglePathTraversal,
            regleCommandInjection,
            regleSSRF,
            reglePrototypePollution,
            regleCryptoFaible,
            reglePromptInjectionIA,
            reglePrismaRawUnsafe,
            regleMongoNoSqlInjection,
            regleNextOpenRedirect,
            regleNestValidationManquante
        ];

        for (const regle of reglesReelles) {
            const validation = this.validerRegle(regle);
            if (validation.valide) {
                this.enregistrerRegle(regle);
            } else {
                console.error(`Regle ${regle.id} invalide:`, validation.erreurs);
            }
        }

        await this.chargerReglesExternesDepuisConfiguration();
    }

    private async chargerReglesExternesDepuisConfiguration(): Promise<void> {
        const configuration = vscode.workspace.getConfiguration('sentinel');
        const dossierReglesExternes = configuration.get<string>('dossierReglesExternes', '').trim();
        if (!dossierReglesExternes) {
            return;
        }

        await this.chargerReglesDepuisDossier(dossierReglesExternes);
    }

    private resoudreCheminRegles(cheminDossier: string): string {
        if (path.isAbsolute(cheminDossier)) {
            return cheminDossier;
        }

        const racineWorkspace = vscode.workspace.workspaceFolders?.[0]?.uri.fsPath;
        if (racineWorkspace) {
            return path.resolve(racineWorkspace, cheminDossier);
        }

        return path.resolve(process.cwd(), cheminDossier);
    }

    private listerFichiersRegles(dossier: string): string[] {
        const resultats: string[] = [];
        const extensionsSupportees = new Set(['.js', '.cjs', '.mjs']);
        const pile = [dossier];

        while (pile.length > 0) {
            const courant = pile.pop();
            if (!courant) {
                continue;
            }

            const entrees = fs.readdirSync(courant, { withFileTypes: true });
            for (const entree of entrees) {
                const cheminEntree = path.join(courant, entree.name);
                if (entree.isDirectory()) {
                    pile.push(cheminEntree);
                    continue;
                }

                if (extensionsSupportees.has(path.extname(entree.name).toLowerCase())) {
                    resultats.push(cheminEntree);
                }
            }
        }

        return resultats;
    }

    private async chargerReglesDepuisModule(cheminModule: string): Promise<RegleSecurite[]> {
        try {
            const nodeRequire = this.obtenirNodeRequire();

            delete nodeRequire.cache[nodeRequire.resolve(cheminModule)];
            const moduleCharge = nodeRequire(cheminModule);

            const candidats: unknown[] = [];
            if (moduleCharge) {
                candidats.push(moduleCharge);
                if (moduleCharge.default) {
                    candidats.push(moduleCharge.default);
                }
                if (moduleCharge.regle) {
                    candidats.push(moduleCharge.regle);
                }
                if (Array.isArray(moduleCharge.regles)) {
                    candidats.push(...moduleCharge.regles);
                }
            }

            const regles: RegleSecurite[] = [];
            for (const candidat of candidats) {
                if (Array.isArray(candidat)) {
                    for (const element of candidat) {
                        if (this.estRegleSecurite(element)) {
                            regles.push(element);
                        }
                    }
                } else if (this.estRegleSecurite(candidat)) {
                    regles.push(candidat);
                }
            }

            return regles;
        } catch (erreur) {
            console.error(`Erreur chargement module de règles ${cheminModule}:`, erreur);
            return [];
        }
    }

    private obtenirNodeRequire(): NodeJS.Require {
        if (typeof __non_webpack_require__ === 'function') {
            return __non_webpack_require__;
        }

        return eval('require') as NodeJS.Require;
    }

    private estRegleSecurite(candidat: unknown): candidat is RegleSecurite {
        if (!candidat || typeof candidat !== 'object') {
            return false;
        }

        const regle = candidat as Partial<RegleSecurite>;
        return Boolean(
            typeof regle.id === 'string' &&
            typeof regle.nom === 'string' &&
            typeof regle.categorie === 'string' &&
            typeof regle.analyser === 'function' &&
            typeof regle.genererCorrection === 'function'
        );
    }

    /**
     * Cree une configuration par defaut pour une regle
     */
    private creerConfigurationParDefaut(idRegle: string): ConfigurationRegle {
        return {
            id: idRegle,
            active: true,
            parametres: {},
            exclusions: {
                fichiers: [],
                motifs: [],
                commentaires: []
            }
        };
    }

    /**
     * Charge la configuration depuis le stockage
     */
    private chargerConfiguration(): void {
        try {
            const configurationJson = vscode.workspace.getConfiguration('sentinel').get<string>('configurationRegles');
            if (configurationJson) {
                const configurations = JSON.parse(configurationJson);
                for (const config of configurations) {
                    this.configurations.set(config.id, config);
                }
                console.log('Configuration des regles chargee');
            }
        } catch (erreur) {
            console.error('Erreur chargement configuration regles:', erreur);
        }
    }

    /**
     * Sauvegarde la configuration dans le stockage
     */
    private sauvegarderConfiguration(): void {
        try {
            const configurations = Array.from(this.configurations.values());
            const configurationJson = JSON.stringify(configurations);
            
            vscode.workspace.getConfiguration('sentinel').update(
                'configurationRegles',
                configurationJson,
                vscode.ConfigurationTarget.Global
            );
        } catch (erreur) {
            console.error('Erreur sauvegarde configuration regles:', erreur);
        }
    }

    /**
     * emet un evenement
     */
    private emettreEvenement<K extends keyof EvenementsGestionnaireRegles>(
        evenement: K,
        data: EvenementsGestionnaireRegles[K]
    ): void {
        const callbacks = this.ecouteurs.get(evenement);
        if (callbacks) {
            for (const callback of callbacks) {
                try {
                    callback(data);
                } catch (erreur) {
                    console.error(`Erreur dans l'ecouteur pour ${evenement}:`, erreur);
                }
            }
        }
    }
}

