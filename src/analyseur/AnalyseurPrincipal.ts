// src/analyseur/AnalyseurPrincipal.ts

import * as vscode from 'vscode';
import { ParseurAST, NoeudAvecContexte } from './ParseurAST';
import { GestionnaireRegles } from './GestionnaireRegles';
import { 
    Vulnerabilite, 
    ResultatsAnalyse, 
    ContexteAnalyse,
    Severite,
    comparerSeverite,
    genererHashVulnerabilite 
} from '../types/Vulnerabilite';
import {
    calculerMultiplicateurRisqueEntreprise,
    construireProfilTechniqueEntreprise,
    detecterBibliothequesGeneriques,
    extraireModulesImportesDepuisAst
} from './ProfilTechniqueEntreprise';

/**
 * Configuration de l'analyseur
 */
interface ConfigurationAnalyseur {
    analyseProfonde: boolean;
    ignorerCommentaires: boolean;
    maxTempsAnalyse: number; // ms
    limiteFichier: number; // lignes
    analyseIncrementielle: boolean;
}

/**
 * Statistiques d'analyse
 */
interface StatistiquesAnalyse {
    debut: Date;
    fin?: Date;
    fichiersAnalyses: number;
    lignesAnalyses: number;
    vulnerabilitesTrouvees: number;
    tempsParsing: number;
    tempsAnalyseRegles: number;
    memoireUtilisee: number;
    cacheHits: number;
    cacheMisses: number;
}

/**
 * Analyseur principal de Sentinel
 * Orchestre le parsing, l'analyse par règles et l'agrégation des résultats
 */
export class AnalyseurPrincipal {
    private parseur: ParseurAST;
    private gestionnaireRegles: GestionnaireRegles;
    private cacheResultats: Map<string, ResultatsAnalyse> = new Map();
    private statistiques: StatistiquesAnalyse;
    private configuration: ConfigurationAnalyseur;
    private enCoursAnalyse: boolean = false;
    private abortController: AbortController | null = null;
    private fileAnalyseQueue: Promise<void> = Promise.resolve();

    constructor(gestionnaireRegles: GestionnaireRegles) {
        this.parseur = new ParseurAST();
        this.gestionnaireRegles = gestionnaireRegles;
        
        this.statistiques = {
            debut: new Date(),
            fichiersAnalyses: 0,
            lignesAnalyses: 0,
            vulnerabilitesTrouvees: 0,
            tempsParsing: 0,
            tempsAnalyseRegles: 0,
            memoireUtilisee: 0,
            cacheHits: 0,
            cacheMisses: 0
        };
        
        this.configuration = {
            analyseProfonde: true,
            ignorerCommentaires: true,
            maxTempsAnalyse: 5000, // 5 secondes max par fichier
            limiteFichier: 10000, // 10k lignes max
            analyseIncrementielle: true
        };
    }

    /**
     * Analyse un document de code
     */
    async analyser(
        code: string, 
        uri: vscode.Uri, 
        options?: Partial<ConfigurationAnalyseur>
    ): Promise<ResultatsAnalyse> {
        const libererAnalyse = await this.verrouillerAnalyse();

        this.enCoursAnalyse = true;
        this.abortController = new AbortController();
        
        const configuration = { ...this.configuration, ...options };
        const debutAnalyse = Date.now();
        const nomFichier = uri.fsPath;

        try {
            // Vérifier les limites
            if (!this.validerLimites(code, configuration)) {
                return this.creerResultatsVides(nomFichier);
            }

            // Vérifier le cache
            const cleCache = this.genererCleCache(code, nomFichier);
            if (configuration.analyseIncrementielle && this.cacheResultats.has(cleCache)) {
                this.statistiques.cacheHits++;
                const resultatsCache = this.cacheResultats.get(cleCache)!;
                return resultatsCache;
            }
            
            this.statistiques.cacheMisses++;

            // Parser le code en AST
            const debutParsing = Date.now();
            let ast;
            
            try {
                ast = this.parseur.parser(code, nomFichier);
            } catch (erreurParsing) {
                console.error(`Erreur parsing ${nomFichier}:`, erreurParsing);
                return this.creerResultatsAvecErreur(nomFichier, erreurParsing);
            }
            
            const finParsing = Date.now();
            this.statistiques.tempsParsing += (finParsing - debutParsing);

            const modulesImportes = extraireModulesImportesDepuisAst(ast, code);
            const framework = this.detecterFramework(modulesImportes, code);
            const bibliotheques = this.detecterBibliotheques(modulesImportes, code);
            const profilTechnique = construireProfilTechniqueEntreprise(modulesImportes, nomFichier, code);

            // Préparer le contexte d'analyse
            const contexte: ContexteAnalyse = {
                fichier: nomFichier,
                contenu: code,
                ast: ast,
                configuration: {
                    reglesActives: this.gestionnaireRegles.obtenirReglesActives(),
                    severiteMinimale: this.obtenirSeveriteMinimaleConfig(),
                    ignorerFichiers: this.obtenirPatternsIgnorer()
                },
                metadata: {
                    langage: this.detecterLangage(nomFichier),
                    framework,
                    bibliotheques,
                    profilTechnique
                }
            };

            // Analyser avec les règles
            const debutAnalyseRegles = Date.now();
            const vulnerabilites = await this.appliquerRegles(contexte);
            const finAnalyseRegles = Date.now();
            this.statistiques.tempsAnalyseRegles += (finAnalyseRegles - debutAnalyseRegles);

            // Filtrer par sévérité minimale
            const severiteMinimale = this.obtenirSeveriteMinimaleConfig();
            const vulnerabilitesFiltrees = vulnerabilites.filter(v =>
                comparerSeverite(v.severite, severiteMinimale) >= 0
            );

            // Générer les résultats
            const resultats = this.genererResultats(
                vulnerabilitesFiltrees, 
                contexte, 
                finAnalyseRegles - debutAnalyseRegles
            );

            // Mettre à jour le cache
            if (configuration.analyseIncrementielle) {
                this.cacheResultats.set(cleCache, resultats);
                this.nettoyerCacheSiNecessaire();
            }

            // Mettre à jour les statistiques
            this.mettreAJourStatistiques(resultats, code);
            return resultats;

        } catch (erreur) {
            if (erreur instanceof Error && erreur.name === 'AbortError') {
                throw new Error('Analyse annulée par l\'utilisateur');
            }

            console.error(`Erreur analyse ${nomFichier}:`, erreur);
            throw new Error(`Echec analyse: ${erreur instanceof Error ? erreur.message : 'Erreur inconnue'}`);
        } finally {
            this.enCoursAnalyse = false;
            this.abortController = null;
            libererAnalyse();
        }
    }

    /**
     * Analyse un projet complet
     */
    async analyserProjet(
        dossier: vscode.WorkspaceFolder,
        progressionCallback?: (progression: number, message: string) => void
    ): Promise<Map<string, ResultatsAnalyse>> {
        const resultatsProjet = new Map<string, ResultatsAnalyse>();
        
        // Trouver tous les fichiers JavaScript/TypeScript
        const fichiers = await vscode.workspace.findFiles(
            '**/*.{js,ts,jsx,tsx}',
            '**/node_modules/**'
        );

        let fichiersAnalyses = 0;
        
        for (const uri of fichiers) {
            if (this.abortController?.signal.aborted) {
                break;
            }

            try {
                const document = await vscode.workspace.openTextDocument(uri);
                const resultats = await this.analyser(document.getText(), uri);
                
                resultatsProjet.set(uri.fsPath, resultats);
                fichiersAnalyses++;

                if (progressionCallback) {
                    const progression = (fichiersAnalyses / fichiers.length) * 100;
                    const message = `Analysé ${fichiersAnalyses}/${fichiers.length} fichiers`;
                    progressionCallback(progression, message);
                }

            } catch (erreur) {
                console.error(`Erreur analyse ${uri.fsPath}:`, erreur);
                continue;
            }
        }

        return resultatsProjet;
    }

    /**
     * Analyse incrémentielle (seulement les changements)
     */
    async analyserIncrementielle(
        ancienCode: string,
        nouveauCode: string,
        uri: vscode.Uri
    ): Promise<ResultatsAnalyse> {
        // Pour l'instant, on analyse tout le code
        // Dans une version future, on pourrait implémenter une analyse différentielle
        return this.analyser(nouveauCode, uri, { analyseIncrementielle: true });
    }

    /**
     * Annule l'analyse en cours
     */
    annulerAnalyse(): void {
        if (this.abortController) {
            this.abortController.abort();
        }
        this.enCoursAnalyse = false;
    }

    /**
     * Réinitialise le cache
     */
    reinitialiserCache(): void {
        this.cacheResultats.clear();
        this.statistiques.cacheHits = 0;
        this.statistiques.cacheMisses = 0;
    }

    /**
     * Obtient les statistiques d'analyse
     */
    obtenirStatistiques(): StatistiquesAnalyse {
        return {
            ...this.statistiques,
            fin: new Date(),
            memoireUtilisee: process.memoryUsage().heapUsed
        };
    }

    /**
     * Met à jour la configuration
     */
    mettreAJourConfiguration(configuration: Partial<ConfigurationAnalyseur>): void {
        this.configuration = { ...this.configuration, ...configuration };
    }

    /**
     * Obtient les résultats du cache
     */
    obtenirResultatsCache(uri: vscode.Uri): ResultatsAnalyse | null {
        // Implémentation simplifiée - dans la réalité, on utiliserait le hash du code
        for (const [cle, resultats] of this.cacheResultats.entries()) {
            if (cle.includes(uri.fsPath)) {
                return resultats;
            }
        }
        return null;
    }

    /**
     * Applique toutes les règles au contexte d'analyse
     */
    private async appliquerRegles(contexte: ContexteAnalyse): Promise<Vulnerabilite[]> {
        const vulnerabilites: Vulnerabilite[] = [];
        const regles = this.gestionnaireRegles.obtenirReglesActivesObjets();
        
        // Types de nœuds à analyser
        const typesNoeuds = [
            'CallExpression',      // Appels de fonction
            'AssignmentExpression', // Affectations
            'VariableDeclaration',  // Déclarations
            'VariableDeclarator',   // Variables individuelles (utile pour secrets hardcodes)
            'ObjectProperty',       // Proprietes de config (secrets, payloads, options)
            'BinaryExpression',     // Opérations binaires
            'TemplateLiteral',      // Templates strings
            'StringLiteral',        // URLs javascript:, attributs inline, signatures litterales
            'MemberExpression',     // Accès membres
            'NewExpression',        // Instanciations
            'FunctionDeclaration',  // Déclarations fonctions
            'ClassMethod',          // Methodes de classes (NestJS controllers)
            'ClassDeclaration',     // Déclarations classes
            'JSXAttribute',         // Props React/JSX dangereuses
            'ImportDeclaration',    // Imports
            'ExportDeclaration',    // Exports
            'IfStatement',          // Conditions
            'ForStatement',         // Boucles
            'WhileStatement',       // Boucles while
            'TryStatement'          // Try-catch
        ];

        // Extraire tous les nœuds d'intérêt
        const noeudsAvecContexte: NoeudAvecContexte[] = [];
        
        for (const typeNoeud of typesNoeuds) {
            const noeuds = this.parseur.extraireNoeudsAvecContexte(contexte.ast, typeNoeud);
            noeudsAvecContexte.push(...noeuds);
            
            // Vérifier l'annulation
            if (this.abortController?.signal.aborted) {
                throw new DOMException('Analyse annulée', 'AbortError');
            }
        }

        // Appliquer chaque règle à chaque nœud
        for (const noeudContexte of noeudsAvecContexte) {
            for (const regle of regles) {
                if (this.abortController?.signal.aborted) {
                    throw new DOMException('Analyse annulée', 'AbortError');
                }

                try {
                    const vulnsTrouvees = regle.analyser(
                        noeudContexte.noeud, 
                        noeudContexte, 
                        contexte
                    );

                    if (vulnsTrouvees && vulnsTrouvees.length > 0) {
                        // Enrichir les vulnérabilités avec le contexte
                        const vulnsEnrichies = vulnsTrouvees.map(vuln => ({
                            ...vuln,
                            fichier: contexte.fichier,
                            ligne: noeudContexte.position.debut.ligne,
                            colonne: noeudContexte.position.debut.colonne,
                            contexteCode: this.parseur.extraireContexteNoeud(
                                contexte.contenu, 
                                noeudContexte.noeud
                            ),
                            codeVulnerable: this.parseur.extraireCodePourNoeud(
                                contexte.contenu, 
                                noeudContexte.noeud
                            ),
                            hashDetection: genererHashVulnerabilite({
                                ...vuln,
                                fichier: contexte.fichier,
                                ligne: noeudContexte.position.debut.ligne,
                                colonne: noeudContexte.position.debut.colonne,
                                codeVulnerable: this.parseur.extraireCodePourNoeud(
                                    contexte.contenu, 
                                    noeudContexte.noeud
                                )
                            })
                        }));

                        vulnerabilites.push(...vulnsEnrichies);
                    }
                } catch (erreurRegle) {
                    console.error(`Erreur règle ${regle.id}:`, erreurRegle);
                    continue;
                }
            }
        }

        // Éliminer les doublons
        return this.eliminerDoublons(vulnerabilites);
    }
    /**
     * Serialise les analyses pour eviter les conflits entre declenchements rapproches
     */
    private async verrouillerAnalyse(): Promise<() => void> {
        const precedente = this.fileAnalyseQueue;
        let liberer!: () => void;
        const courante = new Promise<void>((resolve) => {
            liberer = resolve;
        });

        this.fileAnalyseQueue = precedente.then(() => courante);
        await precedente;

        return () => {
            liberer();
        };
    }
    /**
     * Génère les résultats d'analyse complets
     */
    private genererResultats(
        vulnerabilites: Vulnerabilite[], 
        contexte: ContexteAnalyse, 
        tempsAnalyse: number
    ): ResultatsAnalyse {
        // Calculer les statistiques par catégorie et sévérité
        const parSeverite: Record<Severite, number> = {
            'CRITIQUE': 0,
            'HAUTE': 0,
            'MOYENNE': 0,
            'BASSE': 0
        };

        const parCategorie: Record<string, number> = {};

        for (const vuln of vulnerabilites) {
            parSeverite[vuln.severite]++;
            parCategorie[vuln.categorie] = (parCategorie[vuln.categorie] || 0) + 1;
        }

        // Calculer le score de sécurité (0-100)
        const scoreSecurite = this.calculerScoreSecurite(vulnerabilites, contexte);

        // Générer les recommandations
        const recommendations = this.genererRecommandations(vulnerabilites, contexte);

        return {
            vulnerabilites: vulnerabilites,
            statistiques: {
                total: vulnerabilites.length,
                parSeverite: parSeverite,
                parCategorie: parCategorie,
                fichiersAnalyses: 1,
                tempsAnalyse: tempsAnalyse,
                scoreSecurite: scoreSecurite
            },
            recommendations: recommendations,
            metadata: {
                dateAnalyse: new Date(),
                versionSentinel: '1.0.0',
                configurationUtilisee: contexte.configuration,
                contexteTechnique: contexte.metadata.profilTechnique
            }
        };
    }

    /**
     * Calcule un score de sécurité (0-100)
     */
    private calculerScoreSecurite(vulnerabilites: Vulnerabilite[], contexte: ContexteAnalyse): number {
        if (vulnerabilites.length === 0) {
            return 100;
        }

        let penalite = 0;
        const poids: Record<Severite, number> = {
            'CRITIQUE': 10,
            'HAUTE': 5,
            'MOYENNE': 2,
            'BASSE': 1
        };

        for (const vuln of vulnerabilites) {
            penalite += poids[vuln.severite] || 1;
        }

        const multiplicateurRisque = calculerMultiplicateurRisqueEntreprise(contexte.metadata.profilTechnique);
        penalite *= multiplicateurRisque;

        // Normaliser par taille du code en gardant une pression minimale sur les gros fichiers.
        const lignesCode = contexte.contenu.split('\n').length;
        const facteurNormalisation = Math.max(0.35, Math.min(1, 1000 / lignesCode));
        penalite *= facteurNormalisation;

        // Score final (100 - pénalité, minimum 0)
        return Math.max(0, Math.round(100 - Math.min(penalite, 100)));
    }

    /**
     * Génère des recommandations basées sur les vulnérabilités
     */
    private genererRecommandations(vulnerabilites: Vulnerabilite[], contexte: ContexteAnalyse) {
        const recommendations = {
            prioriteHaute: [] as string[],
            prioriteMoyenne: [] as string[],
            prioriteBasse: [] as string[]
        };

        const vulnsCritiques = vulnerabilites.filter(v => v.severite === 'CRITIQUE');
        const vulnsHautes = vulnerabilites.filter(v => v.severite === 'HAUTE');

        if (vulnsCritiques.length > 0) {
            recommendations.prioriteHaute.push(
                `${vulnsCritiques.length} vulnérabilité(s) critique(s) nécessitent une attention immédiate`
            );
        }

        if (vulnsHautes.length > 0) {
            recommendations.prioriteHaute.push(
                `${vulnsHautes.length} vulnérabilité(s) à haut risque doivent être corrigées rapidement`
            );
        }

        // Recommandations spécifiques par catégorie
        const categories = new Set(vulnerabilites.map(v => v.categorie));
        
        for (const categorie of categories) {
            const count = vulnerabilites.filter(v => v.categorie === categorie).length;
            if (count >= 3) {
                recommendations.prioriteMoyenne.push(
                    `Considérer une revue de code focalisée sur les vulnérabilités de type "${categorie}"`
                );
            }
        }

        const profil = contexte.metadata.profilTechnique;
        if (profil?.exposeInternet && (vulnsCritiques.length > 0 || vulnsHautes.length > 0)) {
            recommendations.prioriteHaute.push(
                'Surface exposée sur Internet detectée: prioriser le patching avant le prochain deploiement.'
            );
        }

        if (profil && profil.basesDeDonnees.length > 0) {
            const contientInjection = vulnerabilites.some((vuln) => vuln.categorie.toLowerCase().includes('injection'));
            if (contientInjection) {
                recommendations.prioriteHaute.push(
                    'Couche base de données detectée avec risque injection: imposer requêtes parametrées et validation schéma.'
                );
            }
        }

        if (profil && profil.ia.length > 0) {
            recommendations.prioriteMoyenne.push(
                'Stack IA détectée: ajouter des garde-fous prompt-injection et filtrage de sortie modèle.'
            );
        }

        if (vulnerabilites.length === 0) {
            recommendations.prioriteBasse.push(
                'Aucune vulnérabilité detectée. Continuez a suivre les bonnes pratiques de sécurité.'
            );
        }

        return recommendations;
    }

    /**
     * Élimine les vulnérabilités en double
     */
    private eliminerDoublons(vulnerabilites: Vulnerabilite[]): Vulnerabilite[] {
        const uniques = new Map<string, Vulnerabilite>();
        
        for (const vuln of vulnerabilites) {
            if (!uniques.has(vuln.hashDetection)) {
                uniques.set(vuln.hashDetection, vuln);
            }
        }
        
        return Array.from(uniques.values());
    }

    /**
     * Valide que le code respecte les limites d'analyse
     */
    private validerLimites(code: string, configuration: ConfigurationAnalyseur): boolean {
        const lignes = code.split('\n').length;
        
        if (lignes > configuration.limiteFichier) {
            console.warn(`Fichier trop volumineux pour analyse: ${lignes} lignes`);
            return false;
        }
        
        return true;
    }

    /**
     * Génère une clé de cache
     */
    private genererCleCache(code: string, nomFichier: string): string {
        const hash = this.hashCode(code);
        return `${nomFichier}:${hash}:${this.gestionnaireRegles.obtenirReglesActives().join(',')}`;
    }

    /**
     * Hash simple d'une chaîne
     */
    private hashCode(str: string): number {
        let hash = 0;
        for (let i = 0; i < str.length; i++) {
            const char = str.charCodeAt(i);
            hash = ((hash << 5) - hash) + char;
            hash = hash & hash;
        }
        return hash;
    }

    /**
     * Nettoie le cache si nécessaire
     */
    private nettoyerCacheSiNecessaire(): void {
        const limiteCache = 100; // Max 100 entrées en cache
        if (this.cacheResultats.size > limiteCache) {
            // Supprimer les plus anciennes entrées
            const entrees = Array.from(this.cacheResultats.entries());
            entrees.sort((a, b) => {
                // Ici on devrait stocker un timestamp avec chaque entrée
                // Pour simplifier, on supprime les premières entrées
                return 0;
            });
            
            const aSupprimer = entrees.slice(0, Math.floor(limiteCache / 4));
            for (const [cle] of aSupprimer) {
                this.cacheResultats.delete(cle);
            }
        }
    }

    /**
     * Crée des résultats vides
     */
    private creerResultatsVides(nomFichier: string): ResultatsAnalyse {
        return {
            vulnerabilites: [],
            statistiques: {
                total: 0,
                parSeverite: { 'CRITIQUE': 0, 'HAUTE': 0, 'MOYENNE': 0, 'BASSE': 0 },
                parCategorie: {},
                fichiersAnalyses: 1,
                tempsAnalyse: 0,
                scoreSecurite: 100
            },
            recommendations: {
                prioriteHaute: [],
                prioriteMoyenne: [],
                prioriteBasse: []
            },
            metadata: {
                dateAnalyse: new Date(),
                versionSentinel: '1.0.0',
                configurationUtilisee: {}
            }
        };
    }

    /**
     * Crée des résultats avec erreur
     */
    private creerResultatsAvecErreur(nomFichier: string, erreur: any): ResultatsAnalyse {
        const resultats = this.creerResultatsVides(nomFichier);
        resultats.recommendations.prioriteHaute.push(
            `Erreur d'analyse: ${erreur instanceof Error ? erreur.message : 'Erreur inconnue'}`
        );
        return resultats;
    }

    /**
     * Met à jour les statistiques
     */
    private mettreAJourStatistiques(resultats: ResultatsAnalyse, code: string): void {
        this.statistiques.fichiersAnalyses++;
        this.statistiques.lignesAnalyses += code.split('\n').length;
        this.statistiques.vulnerabilitesTrouvees += resultats.vulnerabilites.length;
    }

    /**
     * Obtient la sévérité minimale depuis la configuration
     */
    private obtenirSeveriteMinimaleConfig(): Severite {
        const config = vscode.workspace.getConfiguration('sentinel');
        return config.get<Severite>('severiteMinimale', 'MOYENNE');
    }

    /**
     * Obtient les patterns d'ignorance depuis la configuration
     */
    private obtenirPatternsIgnorer(): string[] {
        const config = vscode.workspace.getConfiguration('sentinel');
        return config.get<string[]>('ignorerFichiers', []);
    }

    /**
     * Détecte le langage du fichier
     */
    private detecterLangage(nomFichier: string): string {
        if (nomFichier.endsWith('.ts') || nomFichier.endsWith('.tsx')) {
            return 'typescript';
        }
        return 'javascript';
    }

    /**
     * Détecte le framework utilisé
     */
    private detecterFramework(modulesImportes: string[], code: string): string | undefined {
        const modules = new Set(modulesImportes.map((moduleName) => moduleName.toLowerCase()));
        const contientModule = (...noms: string[]): boolean => {
            return noms.some((nom) => {
                for (const moduleName of modules) {
                    if (moduleName === nom || moduleName.startsWith(`${nom}/`)) {
                        return true;
                    }
                }
                return false;
            });
        };

        if (contientModule('next')) {
            return 'nextjs';
        }
        if (contientModule('react')) {
            return 'react';
        }
        if (contientModule('vue')) {
            return 'vue';
        }
        if (contientModule('@angular/core', '@angular/common', 'angular')) {
            return 'angular';
        }
        if (contientModule('express')) {
            return 'express';
        }
        if (contientModule('fastify')) {
            return 'fastify';
        }
        if (contientModule('@nestjs/core', '@nestjs/common')) {
            return 'nestjs';
        }

        // Fallback texte (moins fiable) pour les cas partiels.
        const codeMinuscule = code.toLowerCase();
        if (codeMinuscule.includes('from "next') || codeMinuscule.includes("from 'next")) {
            return 'nextjs';
        }
        if (codeMinuscule.includes('from "react') || codeMinuscule.includes("from 'react")) {
            return 'react';
        }
        if (codeMinuscule.includes('from "vue') || codeMinuscule.includes("from 'vue")) {
            return 'vue';
        }
        if (codeMinuscule.includes('@angular/core')) {
            return 'angular';
        }
        if (codeMinuscule.includes("require('express'") || codeMinuscule.includes('require("express"')) {
            return 'express';
        }
        
        return undefined;
    }

    /**
     * Détecte les bibliothèques utilisées
     */
    private detecterBibliotheques(modulesImportes: string[], code: string): string[] {
        return detecterBibliothequesGeneriques(modulesImportes, code);
    }
}
