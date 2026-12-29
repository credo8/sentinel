// src/analyseur/ParseurAST.ts

import * as babelParser from '@babel/parser';
import traverse, { NodePath } from '@babel/traverse';
import * as t from '@babel/types';
import type * as vscode from 'vscode';

/**
 * Options de parsing pour Babel adaptées à JavaScript/TypeScript moderne
 */
const OPTIONS_PARSING: babelParser.ParserOptions = {
    sourceType: 'module',
    plugins: [
        // JavaScript/TypeScript
        'typescript',
        'jsx',
        
        // Proposals ECMAScript
        'asyncGenerators',
        'bigInt',
        'classProperties',
        'classPrivateProperties',
        'classPrivateMethods',
        'decorators-legacy',
        'doExpressions',
        'dynamicImport',
        'exportDefaultFrom',
        'exportNamespaceFrom',
        'functionBind',
        'importMeta',
        'logicalAssignment',
        'nullishCoalescingOperator',
        'numericSeparator',
        'objectRestSpread',
        'optionalCatchBinding',
        'optionalChaining',
        'partialApplication',
        ['pipelineOperator', { proposal: 'minimal' }],
        'throwExpressions',
        
        // Extensions
        'decoratorAutoAccessors'
    ],
    tokens: true,
    errorRecovery: true,
    allowImportExportEverywhere: true,
    allowReturnOutsideFunction: true,
    allowSuperOutsideMethod: true,
    allowUndeclaredExports: true
};

/**
 * Représente une position dans le code source
 */
export interface PositionSource {
    ligne: number;
    colonne: number;
    index: number;
}

/**
 * Représente une plage dans le code source
 */
export interface PlageSource {
    debut: PositionSource;
    fin: PositionSource;
}

/**
 * Informations sur un nœud AST avec contexte
 */
export interface NoeudAvecContexte {
    noeud: t.Node;
    chemin: NodePath<t.Node>;
    parent?: t.Node;
    parents: t.Node[];
    portee: Map<string, t.Node>;
    position: PlageSource;
}

/**
 * Parseur AST avancé pour JavaScript/TypeScript
 * Transforme le code source en AST analysable avec contexte riche
 */
export class ParseurAST {
    private cacheAST: Map<string, { ast: t.File, timestamp: number }> = new Map();
    private readonly TTL_CACHE = 30000; // 30 secondes
    
    /**
     * Parse le code source en AST avec gestion d'erreurs
     */
    parser(code: string, fichier?: string): t.File {
        const cleCache = fichier ? `${fichier}:${hashCode(code)}` : null;
        
        if (cleCache && this.cacheAST.has(cleCache)) {
            const cache = this.cacheAST.get(cleCache)!;
            if (Date.now() - cache.timestamp < this.TTL_CACHE) {
                return cache.ast;
            }
        }
        
        try {
            const ast = babelParser.parse(code, { ...OPTIONS_PARSING, sourceFilename: fichier });
            
            if (cleCache) {
                this.cacheAST.set(cleCache, {
                    ast,
                    timestamp: Date.now()
                });
                
                // Nettoyer le cache périodiquement
                if (this.cacheAST.size > 100) {
                    this.nettoyerCache();
                }
            }
            
            return ast;
        } catch (erreur) {
            const messageErreur = erreur instanceof Error ? erreur.message : 'Erreur inconnue de parsing';
            const details = erreur instanceof Error && erreur.stack ? `\nStack: ${erreur.stack}` : '';
            
            throw new Error(`Échec du parsing AST: ${messageErreur}${details}`);
        }
    }
    
    /**
     * Parse un fichier depuis VSCode
     */
    parserDocument(document: vscode.TextDocument): t.File {
        return this.parser(document.getText(), document.fileName);
    }
    
    /**
     * Extrait tous les nœuds d'un type spécifique avec contexte
     */
    extraireNoeudsAvecContexte(ast: t.File, typeNoeud: string): NoeudAvecContexte[] {
        const noeuds: NoeudAvecContexte[] = [];
        const self = this;

        traverse(ast, {
            enter(chemin) {
                if (chemin.node.type === typeNoeud) {
                    const parents: t.Node[] = [];
                    let parentChemin: NodePath<t.Node> | null = chemin.parentPath;
                    
                    while (parentChemin) {
                        parents.push(parentChemin.node);
                        parentChemin = parentChemin.parentPath;
                    }
                    
                    const position = self.obtenirPositionNoeud(chemin.node);
                    
                    let portee: Map<string, t.Node>;
                    try {
                        portee = self.construirePorteeDepuisChemin(chemin);
                    } catch {
                        portee = new Map<string, t.Node>();
                    }

                    noeuds.push({
                        noeud: chemin.node,
                        chemin: chemin,
                        parent: chemin.parent,
                        parents: parents,
                        portee,
                        position: position
                    });
                }
            }
        });

        return noeuds;
    }
    
    /**
     * Trouve les nœuds correspondant à un motif AST
     */
    trouverNoeudsParMotif(ast: t.File, motif: (noeud: t.Node) => boolean): NoeudAvecContexte[] {
        const resultats: NoeudAvecContexte[] = [];
        const self = this;
        traverse(ast, {
            enter(chemin) {
                if (motif(chemin.node)) {
                    const parents: t.Node[] = [];
                    let parentChemin: NodePath<t.Node> | null = chemin.parentPath;
                    
                    while (parentChemin) {
                        parents.push(parentChemin.node);
                        parentChemin = parentChemin.parentPath;
                    }
                    
                    const position = self.obtenirPositionNoeud(chemin.node);
                    
                    resultats.push({
                        noeud: chemin.node,
                        chemin: chemin,
                        parent: chemin.parent,
                        parents: parents,
                        portee: (() => {
                            try { return self.construirePorteeDepuisChemin(chemin); }
                            catch { return new Map<string, t.Node>(); }
                        })(),
                        position: position
                    });
                }
            }
        });

        return resultats;
    }

    private construirePorteeDepuisChemin(chemin: NodePath<t.Node>): Map<string, t.Node> {
        const portee = new Map<string, t.Node>();
        const bindings = chemin.scope.getAllBindings();

        for (const [nom, binding] of Object.entries(bindings)) {
            portee.set(nom, binding.path.node);
        }

        return portee;
    }
    
    /**
     * Extrait le code source pour un nœud
     */
    extraireCodePourNoeud(codeSource: string, noeud: t.Node): string {
        if (!noeud.start || !noeud.end) {
            return '';
        }
        
        return codeSource.substring(noeud.start, noeud.end);
    }
    
    /**
     * Extrait le contexte autour d'un nœud (lignes avant/après)
     */
    extraireContexteNoeud(codeSource: string, noeud: t.Node, lignesContexte = 3): string {
        if (!noeud.loc) {
            return this.extraireCodePourNoeud(codeSource, noeud);
        }
        
        const lignes = codeSource.split('\n');
        const ligneDebut = Math.max(0, noeud.loc.start.line - 1 - lignesContexte);
        const ligneFin = Math.min(lignes.length, noeud.loc.end.line + lignesContexte);
        
        return lignes.slice(ligneDebut, ligneFin).join('\n');
    }
    
    /**
     * Trouve toutes les références à une variable
     */
    trouverReferencesVariable(ast: t.File, nomVariable: string): NoeudAvecContexte[] {
        return this.trouverNoeudsParMotif(ast, (noeud) => {
            if (t.isIdentifier(noeud) && noeud.name === nomVariable) {
                return true;
            }
            
            if (t.isMemberExpression(noeud)) {
                if (t.isIdentifier(noeud.property) && noeud.property.name === nomVariable) {
                    return true;
                }
            }
            
            return false;
        });
    }
    
    /**
     * Analyse les flux de données basiques (suivi des variables)
     */
    analyserFluxDonnees(ast: t.File, positionDebut: PositionSource): Map<string, t.Node[]> {
        const flux = new Map<string, t.Node[]>();
        let dansPortee = false;
        const self = this;
        
        traverse(ast, {
            enter(chemin) {
                if (!dansPortee && self.estApresPosition(chemin.node, positionDebut)) {
                    dansPortee = true;
                }
                
                if (!dansPortee) {
                    return;
                }
                
                // Suivre les affectations
                if (t.isAssignmentExpression(chemin.node)) {
                    const gauche = chemin.node.left;
                    
                    if (t.isIdentifier(gauche)) {
                        const affectations = flux.get(gauche.name) || [];
                        affectations.push(chemin.node);
                        flux.set(gauche.name, affectations);
                    }
                }
                
                // Suivre les déclarations
                if (t.isVariableDeclarator(chemin.node) && t.isIdentifier(chemin.node.id)) {
                    const declarations = flux.get(chemin.node.id.name) || [];
                    declarations.push(chemin.node);
                    flux.set(chemin.node.id.name, declarations);
                }
            }
        });
        
        return flux;
    }
    
    /**
     * Trouve les fonctions/méthodes qui reçoivent des paramètres
     */
    trouverFonctionsAvecParametres(ast: t.File): Array<{
        fonction: t.FunctionDeclaration | t.FunctionExpression | t.ArrowFunctionExpression,
        parametres: t.Identifier[],
        corps: t.Node
    }> {
        const fonctions: Array<{
            fonction: t.FunctionDeclaration | t.FunctionExpression | t.ArrowFunctionExpression,
            parametres: t.Identifier[],
            corps: t.Node
        }> = [];
        
        traverse(ast, {
            enter(chemin) {
                if (t.isFunctionDeclaration(chemin.node) || 
                    t.isFunctionExpression(chemin.node) || 
                    t.isArrowFunctionExpression(chemin.node)) {
                    
                    const parametres: t.Identifier[] = [];
                    
                    chemin.node.params.forEach(param => {
                        if (t.isIdentifier(param)) {
                            parametres.push(param);
                        } else if (t.isAssignmentPattern(param) && t.isIdentifier(param.left)) {
                            parametres.push(param.left);
                        } else if (t.isRestElement(param) && t.isIdentifier(param.argument)) {
                            parametres.push(param.argument);
                        }
                    });
                    
                    fonctions.push({
                        fonction: chemin.node,
                        parametres: parametres,
                        corps: chemin.node.body
                    });
                }
            }
        });
        
        return fonctions;
    }
    
    /**
     * Détecte les appels de fonctions/méthodes
     */
    trouverAppelsFonctions(ast: t.File): Array<{
        appel: t.CallExpression,
        nomFonction: string,
        arguments: t.Node[],
        position: PlageSource
    }> {
        const appels: Array<{
            appel: t.CallExpression,
            nomFonction: string,
            arguments: t.Node[],
            position: PlageSource
        }> = [];
        const self = this;
        
        traverse(ast, {
            enter(chemin) {
                if (t.isCallExpression(chemin.node)) {
                    let nomFonction = 'fonction anonyme';
                    
                    if (t.isIdentifier(chemin.node.callee)) {
                        nomFonction = chemin.node.callee.name;
                    } else if (t.isMemberExpression(chemin.node.callee)) {
                        if (t.isIdentifier(chemin.node.callee.property)) {
                            nomFonction = chemin.node.callee.property.name;
                        }
                    }
                    
                    const position = self.obtenirPositionNoeud(chemin.node);
                    
                    appels.push({
                        appel: chemin.node,
                        nomFonction: nomFonction,
                        arguments: chemin.node.arguments,
                        position: position
                    });
                }
            }
        });
        
        return appels;
    }
    
    /**
     * Vérifie si un nœud est dans une portée spécifique (fonction, boucle, etc.)
     */
    obtenirPorteeNoeud(noeud: t.Node): string {
        const portees: string[] = [];
        
        function analyserPortee(n: t.Node): void {
            if (t.isFunctionDeclaration(n) || t.isFunctionExpression(n) || t.isArrowFunctionExpression(n)) {
                portees.push('fonction');
            } else if (t.isBlockStatement(n)) {
                portees.push('bloc');
            } else if (t.isForStatement(n) || t.isWhileStatement(n) || t.isDoWhileStatement(n)) {
                portees.push('boucle');
            } else if (t.isIfStatement(n) || t.isSwitchStatement(n)) {
                portees.push('condition');
            } else if (t.isTryStatement(n)) {
                portees.push('try-catch');
            } else if (t.isClassDeclaration(n) || t.isClassExpression(n)) {
                portees.push('classe');
            }
        }
        
        // Parcourir récursivement les parents (simplifié)
        let noeudCourant: any = noeud;
        while (noeudCourant) {
            analyserPortee(noeudCourant);
            noeudCourant = noeudCourant.parent;
        }
        
        return portees.reverse().join(' > ') || 'global';
    }
    
    /**
     * Génère un AST modifié avec des transformations
     */
    transformerAST(ast: t.File, transformations: Array<(noeud: t.Node) => t.Node | null>): t.File {
        const nouvelAST = babelParser.parse('', OPTIONS_PARSING);
        
        traverse(ast, {
            enter(chemin) {
                for (const transformation of transformations) {
                    const resultat = transformation(chemin.node);
                    if (resultat) {
                        chemin.replaceWith(resultat);
                        break;
                    }
                }
            }
        });
        
        return ast;
    }
    
    /**
     * Valide la syntaxe du code sans parser complètement
     */
    validerSyntaxe(code: string): { valide: boolean, erreur?: string, position?: PositionSource } {
        try {
            babelParser.parse(code, {
                ...OPTIONS_PARSING,
                errorRecovery: false
            });
            return { valide: true };
        } catch (erreur) {
            if (erreur instanceof Error && 'pos' in erreur) {
                const pos = (erreur as any).pos;
                const lignes = code.substring(0, pos).split('\n');
                const ligne = lignes.length;
                const colonne = lignes[lignes.length - 1].length;
                
                return {
                    valide: false,
                    erreur: erreur.message,
                    position: { ligne, colonne, index: pos }
                };
            }
            
            return {
                valide: false,
                erreur: erreur instanceof Error ? erreur.message : 'Erreur de syntaxe inconnue'
            };
        }
    }
    
    /**
     * Obtient la position d'un nœud dans le source
     */
    private obtenirPositionNoeud(noeud: t.Node): PlageSource {
        if (!noeud.loc) {
            return {
                debut: { ligne: 0, colonne: 0, index: 0 },
                fin: { ligne: 0, colonne: 0, index: 0 }
            };
        }
        
        return {
            debut: {
                ligne: noeud.loc.start.line,
                colonne: noeud.loc.start.column,
                index: noeud.start || 0
            },
            fin: {
                ligne: noeud.loc.end.line,
                colonne: noeud.loc.end.column,
                index: noeud.end || 0
            }
        };
    }
    
    /**
     * Vérifie si un nœud est après une position donnée
     */
    private estApresPosition(noeud: t.Node, position: PositionSource): boolean {
        if (!noeud.loc) {
            return false;
        }
        
        if (noeud.loc.start.line > position.ligne) {
            return true;
        }
        
        if (noeud.loc.start.line === position.ligne && noeud.loc.start.column >= position.colonne) {
            return true;
        }
        
        return false;
    }
    
    /**
     * Nettoie le cache AST
     */
    private nettoyerCache(): void {
        const maintenant = Date.now();
        for (const [cle, valeur] of this.cacheAST.entries()) {
            if (maintenant - valeur.timestamp > this.TTL_CACHE) {
                this.cacheAST.delete(cle);
            }
        }
    }
}

/**
 * Extension de String pour générer un hash simple
 */
function hashCode(value: string): number {
    let hash = 0;
    for (let i = 0; i < value.length; i++) {
        const char = value.charCodeAt(i);
        hash = ((hash << 5) - hash) + char;
        hash = hash & hash;
    }
    return hash;
}

export default ParseurAST;


