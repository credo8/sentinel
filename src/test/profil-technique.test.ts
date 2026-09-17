import * as assert from 'assert';
import { ParseurAST } from '../analyseur/ParseurAST';
import {
    calculerMultiplicateurRisqueEntreprise,
    construireProfilTechniqueEntreprise,
    extraireModulesImportesDepuisAst
} from '../analyseur/ProfilTechniqueEntreprise';

suite('Profil Technique Entreprise', () => {
    test('detecte un profil full-stack moderne', () => {
        const code = `
            import express from 'express';
            import { PrismaClient } from '@prisma/client';
            import { S3Client } from '@aws-sdk/client-s3';
            import OpenAI from 'openai';
            import jwt from 'jsonwebtoken';

            const app = express();
            app.listen(3000);

            const prisma = new PrismaClient();
            const token = process.env.JWT_SECRET;
        `;

        const parseur = new ParseurAST();
        const ast = parseur.parser(code, 'src/api/users.controller.ts');
        const modules = extraireModulesImportesDepuisAst(ast, code);
        const profil = construireProfilTechniqueEntreprise(modules, 'src/api/users.controller.ts', code);

        assert.ok(profil.backend.includes('express'));
        assert.ok(profil.basesDeDonnees.includes('prisma'));
        assert.ok(profil.infraCloud.includes('aws'));
        assert.ok(profil.ia.includes('openai'));
        assert.ok(profil.auth.includes('jsonwebtoken'));
        assert.strictEqual(profil.exposeInternet, true);
        assert.strictEqual(profil.traiteDonneesSensibles, true);
    });

    test('calcule un multiplicateur de risque superieur a 1 pour un contexte expose', () => {
        const multiplicateur = calculerMultiplicateurRisqueEntreprise({
            frontend: ['nextjs'],
            backend: ['express'],
            basesDeDonnees: ['prisma'],
            infraCloud: ['aws'],
            ia: ['openai'],
            auth: ['jsonwebtoken'],
            messaging: [],
            observabilite: [],
            orchestrateurs: [],
            exposeInternet: true,
            traiteDonneesSensibles: true
        });

        assert.ok(multiplicateur > 1.3);
    });
});
