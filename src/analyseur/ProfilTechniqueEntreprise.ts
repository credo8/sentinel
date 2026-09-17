import traverse from '@babel/traverse';
import * as t from '@babel/types';
import { ProfilTechniqueEntreprise } from '../types/Vulnerabilite';

type CategorieTechnique = Exclude<
    keyof ProfilTechniqueEntreprise,
    'exposeInternet' | 'traiteDonneesSensibles'
>;

interface MatcherModule {
    categorie: CategorieTechnique;
    label: string;
    match: (moduleName: string) => boolean;
}

const correspondancePrefixe = (...prefixes: string[]) => {
    return (moduleName: string): boolean =>
        prefixes.some((prefix) => moduleName === prefix || moduleName.startsWith(`${prefix}/`));
};

const MATCHERS: MatcherModule[] = [
    // Frontend
    { categorie: 'frontend', label: 'react', match: correspondancePrefixe('react') },
    { categorie: 'frontend', label: 'nextjs', match: correspondancePrefixe('next') },
    { categorie: 'frontend', label: 'vue', match: correspondancePrefixe('vue') },
    { categorie: 'frontend', label: 'nuxt', match: correspondancePrefixe('nuxt') },
    { categorie: 'frontend', label: 'angular', match: correspondancePrefixe('@angular') },
    { categorie: 'frontend', label: 'svelte', match: correspondancePrefixe('svelte') },
    { categorie: 'frontend', label: 'remix', match: correspondancePrefixe('@remix-run', 'remix') },

    // Backend
    { categorie: 'backend', label: 'express', match: correspondancePrefixe('express') },
    { categorie: 'backend', label: 'fastify', match: correspondancePrefixe('fastify') },
    { categorie: 'backend', label: 'koa', match: correspondancePrefixe('koa') },
    { categorie: 'backend', label: 'hapi', match: correspondancePrefixe('@hapi/hapi') },
    { categorie: 'backend', label: 'nestjs', match: correspondancePrefixe('@nestjs/core', '@nestjs/common') },
    { categorie: 'backend', label: 'hono', match: correspondancePrefixe('hono') },

    // Databases
    { categorie: 'basesDeDonnees', label: 'prisma', match: correspondancePrefixe('@prisma/client', 'prisma') },
    { categorie: 'basesDeDonnees', label: 'sequelize', match: correspondancePrefixe('sequelize') },
    { categorie: 'basesDeDonnees', label: 'typeorm', match: correspondancePrefixe('typeorm') },
    { categorie: 'basesDeDonnees', label: 'knex', match: correspondancePrefixe('knex') },
    { categorie: 'basesDeDonnees', label: 'mongoose', match: correspondancePrefixe('mongoose') },
    { categorie: 'basesDeDonnees', label: 'mongodb', match: correspondancePrefixe('mongodb') },
    { categorie: 'basesDeDonnees', label: 'postgres', match: correspondancePrefixe('pg') },
    { categorie: 'basesDeDonnees', label: 'mysql', match: correspondancePrefixe('mysql2', 'mysql') },
    { categorie: 'basesDeDonnees', label: 'redis', match: correspondancePrefixe('redis', 'ioredis') },

    // Cloud / Infra
    { categorie: 'infraCloud', label: 'aws', match: (moduleName) => moduleName === 'aws-sdk' || moduleName.startsWith('@aws-sdk/') },
    { categorie: 'infraCloud', label: 'gcp', match: correspondancePrefixe('@google-cloud') },
    { categorie: 'infraCloud', label: 'azure', match: correspondancePrefixe('@azure') },
    { categorie: 'infraCloud', label: 'firebase', match: correspondancePrefixe('firebase-admin', 'firebase') },
    { categorie: 'infraCloud', label: 'supabase', match: correspondancePrefixe('@supabase/supabase-js') },

    // AI
    { categorie: 'ia', label: 'openai', match: correspondancePrefixe('openai') },
    { categorie: 'ia', label: 'anthropic', match: correspondancePrefixe('@anthropic-ai/sdk', 'anthropic') },
    { categorie: 'ia', label: 'langchain', match: correspondancePrefixe('langchain', '@langchain/core', '@langchain/openai') },
    { categorie: 'ia', label: 'llamaindex', match: correspondancePrefixe('llamaindex') },
    { categorie: 'ia', label: 'huggingface', match: correspondancePrefixe('@huggingface/inference') },
    { categorie: 'ia', label: 'cohere', match: correspondancePrefixe('cohere-ai') },

    // Auth / Identity
    { categorie: 'auth', label: 'jsonwebtoken', match: correspondancePrefixe('jsonwebtoken') },
    { categorie: 'auth', label: 'jose', match: correspondancePrefixe('jose') },
    { categorie: 'auth', label: 'passport', match: correspondancePrefixe('passport') },
    { categorie: 'auth', label: 'next-auth', match: correspondancePrefixe('next-auth') },
    { categorie: 'auth', label: 'auth0', match: correspondancePrefixe('auth0') },
    { categorie: 'auth', label: 'firebase-auth', match: correspondancePrefixe('firebase/auth') },

    // Messaging
    { categorie: 'messaging', label: 'kafka', match: correspondancePrefixe('kafkajs') },
    { categorie: 'messaging', label: 'rabbitmq', match: correspondancePrefixe('amqplib') },
    { categorie: 'messaging', label: 'bullmq', match: correspondancePrefixe('bullmq', 'bull') },
    { categorie: 'messaging', label: 'nats', match: correspondancePrefixe('nats') },

    // Observability
    { categorie: 'observabilite', label: 'sentry', match: correspondancePrefixe('@sentry/node', '@sentry/browser', '@sentry/nextjs') },
    { categorie: 'observabilite', label: 'opentelemetry', match: correspondancePrefixe('@opentelemetry/api', '@opentelemetry/sdk-node') },
    { categorie: 'observabilite', label: 'winston', match: correspondancePrefixe('winston') },
    { categorie: 'observabilite', label: 'pino', match: correspondancePrefixe('pino') },

    // Orchestration / Runtime
    { categorie: 'orchestrateurs', label: 'docker', match: correspondancePrefixe('dockerode') },
    { categorie: 'orchestrateurs', label: 'kubernetes', match: correspondancePrefixe('@kubernetes/client-node') }
];

const LISTES_MODULES_INTERESSANTS = new Set([
    'lodash', 'axios', 'graphql', 'rxjs', 'zod', 'stripe'
]);

function normaliserNomModule(moduleName: string): string {
    return moduleName.trim().toLowerCase();
}

function versTableauTrie(elements: Set<string>): string[] {
    return Array.from(elements.values()).sort((a, b) => a.localeCompare(b));
}

export function extraireModulesImportesDepuisAst(ast: t.File, code?: string): string[] {
    const modules = new Set<string>();

    try {
        traverse(ast, {
            ImportDeclaration: (chemin) => {
                modules.add(normaliserNomModule(chemin.node.source.value));
            },
            CallExpression: (chemin) => {
                const appel = chemin.node;
                const premierArgument = appel.arguments[0];

                if (
                    t.isIdentifier(appel.callee) &&
                    appel.callee.name === 'require' &&
                    premierArgument &&
                    t.isStringLiteral(premierArgument)
                ) {
                    modules.add(normaliserNomModule(premierArgument.value));
                    return;
                }

                if (
                    t.isImport(appel.callee) &&
                    premierArgument &&
                    t.isStringLiteral(premierArgument)
                ) {
                    modules.add(normaliserNomModule(premierArgument.value));
                }
            }
        });
    } catch {
        // Fallback ci-dessous.
    }

    if (modules.size === 0 && code) {
        const regexes = [
            /from\s+['"]([^'"]+)['"]/g,
            /require\s*\(\s*['"]([^'"]+)['"]\s*\)/g,
            /import\s*\(\s*['"]([^'"]+)['"]\s*\)/g
        ];

        for (const regex of regexes) {
            let match = regex.exec(code);
            while (match) {
                modules.add(normaliserNomModule(match[1]));
                match = regex.exec(code);
            }
        }
    }

    return Array.from(modules.values());
}

export function detecterBibliothequesGeneriques(modulesImportes: Iterable<string>, code: string): string[] {
    const trouvees = new Set<string>();
    const normalises = new Set(Array.from(modulesImportes, normaliserNomModule));

    for (const moduleName of normalises) {
        for (const bibliotheque of LISTES_MODULES_INTERESSANTS) {
            if (moduleName === bibliotheque || moduleName.startsWith(`${bibliotheque}/`)) {
                trouvees.add(bibliotheque);
            }
        }
    }

    const codeMinuscule = code.toLowerCase();
    for (const bibliotheque of LISTES_MODULES_INTERESSANTS) {
        if (codeMinuscule.includes(bibliotheque)) {
            trouvees.add(bibliotheque);
        }
    }

    return versTableauTrie(trouvees);
}

export function construireProfilTechniqueEntreprise(
    modulesImportes: Iterable<string>,
    nomFichier: string,
    code: string
): ProfilTechniqueEntreprise {
    const categories: Record<CategorieTechnique, Set<string>> = {
        frontend: new Set(),
        backend: new Set(),
        basesDeDonnees: new Set(),
        infraCloud: new Set(),
        ia: new Set(),
        auth: new Set(),
        messaging: new Set(),
        observabilite: new Set(),
        orchestrateurs: new Set()
    };

    const modulesNormalises = Array.from(modulesImportes, normaliserNomModule);
    for (const moduleName of modulesNormalises) {
        for (const matcher of MATCHERS) {
            if (matcher.match(moduleName)) {
                categories[matcher.categorie].add(matcher.label);
            }
        }
    }

    const codeSansCommentaires = code
        .replace(/\/\*[\s\S]*?\*\//g, ' ')
        .replace(/\/\/.*$/gm, ' ');
    const cheminNormalise = nomFichier.replace(/\\/g, '/').toLowerCase();

    const contientServeurHttp = /\b(app|server|router)\.(listen|use)\b|\bcreateServer\s*\(|\bserve\s*\(/i.test(codeSansCommentaires);
    const cheminExposeHttp = /(\/|^)(api|routes?|controllers?|handlers?|middlewares?|server)\b/.test(cheminNormalise);
    const utiliseFrameworkServeur = categories.backend.size > 0 || categories.frontend.has('nextjs') || categories.frontend.has('remix');

    const marqueursSensibles = /\b(password|passwd|secret|token|api[_-]?key|authorization|cookie|session|ssn|iban|credit|card|cvv|private[_-]?key)\b/i;
    const traiteDonneesSensibles = categories.basesDeDonnees.size > 0 || categories.auth.size > 0 || marqueursSensibles.test(codeSansCommentaires);

    return {
        frontend: versTableauTrie(categories.frontend),
        backend: versTableauTrie(categories.backend),
        basesDeDonnees: versTableauTrie(categories.basesDeDonnees),
        infraCloud: versTableauTrie(categories.infraCloud),
        ia: versTableauTrie(categories.ia),
        auth: versTableauTrie(categories.auth),
        messaging: versTableauTrie(categories.messaging),
        observabilite: versTableauTrie(categories.observabilite),
        orchestrateurs: versTableauTrie(categories.orchestrateurs),
        exposeInternet: contientServeurHttp || cheminExposeHttp || utiliseFrameworkServeur,
        traiteDonneesSensibles
    };
}

export function calculerMultiplicateurRisqueEntreprise(profil?: ProfilTechniqueEntreprise): number {
    if (!profil) {
        return 1;
    }

    let multiplicateur = 1;

    if (profil.exposeInternet) {
        multiplicateur += 0.2;
    }

    if (profil.traiteDonneesSensibles) {
        multiplicateur += 0.15;
    }

    const categoriesActives = [
        profil.frontend.length,
        profil.backend.length,
        profil.basesDeDonnees.length,
        profil.infraCloud.length,
        profil.ia.length,
        profil.auth.length,
        profil.messaging.length,
        profil.orchestrateurs.length
    ].filter((taille) => taille > 0).length;

    if (categoriesActives >= 4) {
        multiplicateur += 0.1;
    }
    if (categoriesActives >= 6) {
        multiplicateur += 0.1;
    }

    if (profil.backend.length > 0 && profil.ia.length > 0) {
        multiplicateur += 0.05;
    }

    return Math.min(1.7, Number(multiplicateur.toFixed(2)));
}
