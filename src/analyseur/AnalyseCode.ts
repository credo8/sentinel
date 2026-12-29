import * as t from '@babel/types';
import { ParseurAST } from './ParseurAST';
import {
    ContexteAnalyse,
    filtrerIgnorees,
    genererHashVulnerabilite,
    RegleSecurite,
    Vulnerabilite
} from '../types/Vulnerabilite';
import {
    construireProfilTechniqueEntreprise,
    detecterBibliothequesGeneriques,
    extraireModulesImportesDepuisAst
} from './ProfilTechniqueEntreprise';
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

/** Analyse d'un fichier sans dépendre de VS Code : partagée par l'extension et la ligne de commande */
export const REGLES: RegleSecurite[] = [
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

const TYPES_NOEUDS = [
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
    'ForOfStatement',       // Copies de propriétés (prototype pollution)
    'ForInStatement',
    'WhileStatement',       // Boucles while
    'TryStatement'          // Try-catch
];

export function analyserTexte(code: string, fichier: string): Vulnerabilite[] {
    const parseur = new ParseurAST();
    const ast = parseur.parser(code, fichier);
    const contexte = creerContexte(code, fichier, ast, {
        reglesActives: REGLES.map((r) => r.id), severiteMinimale: 'BASSE', ignorerFichiers: []
    });
    return filtrerIgnorees(code, appliquerRegles(contexte, REGLES, parseur));
}

export function creerContexte(
    code: string, fichier: string, ast: t.File, configuration: ContexteAnalyse['configuration']
): ContexteAnalyse {
    const modules = extraireModulesImportesDepuisAst(ast, code);
    return {
        fichier, contenu: code, ast, configuration,
        metadata: {
            langage: /\.tsx?$/.test(fichier) ? 'typescript' : 'javascript',
            framework: detecterFramework(modules, code),
            bibliotheques: detecterBibliothequesGeneriques(modules, code),
            profilTechnique: construireProfilTechniqueEntreprise(modules, fichier, code)
        }
    };
}

export function appliquerRegles(
    contexte: ContexteAnalyse, regles: RegleSecurite[], parseur: ParseurAST, estAnnulee = (): boolean => false
): Vulnerabilite[] {
    const uniques = new Map<string, Vulnerabilite>();
    const noeuds = parseur.extraireNoeudsAvecContexte(contexte.ast, ...TYPES_NOEUDS);
    for (const type of TYPES_NOEUDS) {
        for (const noeudContexte of noeuds.filter((n) => n.noeud.type === type)) {
            if (estAnnulee()) { throw new DOMException('Analyse annulée', 'AbortError'); }
            const { noeud, position: { debut } } = noeudContexte;
            for (const regle of regles) {
                try {
                    for (const vuln of regle.analyser(noeud, noeudContexte, contexte)) {
                        const complete = {
                            ...vuln,
                            fichier: contexte.fichier,
                            ligne: debut.ligne,
                            colonne: debut.colonne,
                            contexteCode: parseur.extraireContexteNoeud(contexte.contenu, noeud),
                            codeVulnerable: parseur.extraireCodePourNoeud(contexte.contenu, noeud)
                        };
                        complete.hashDetection = genererHashVulnerabilite(complete);
                        if (!uniques.has(complete.hashDetection)) { uniques.set(complete.hashDetection, complete); }
                    }
                } catch (erreur) {
                    console.error(`Erreur règle ${regle.id}:`, erreur);
                }
            }
        }
    }
    return [...uniques.values()];
}

/**
 * Détecte le framework utilisé
 */
function detecterFramework(modulesImportes: string[], code: string): string | undefined {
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
