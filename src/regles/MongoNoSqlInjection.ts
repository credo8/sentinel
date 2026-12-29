import * as t from '@babel/types';
import {
    RegleSecurite,
    Vulnerabilite,
    Correction,
    Severite,
    creerVulnerabilite,
    MetadonneesOWASP,
    RessourceApprentissage
} from '../types/Vulnerabilite';
import { NoeudAvecContexte } from '../analyseur/ParseurAST';
import { moteurTaintInterFonctions } from '../analyseur/MoteurTaintInterFonctions';
import { ContexteAnalyse } from '../types/Vulnerabilite';

/**
 * Types d'injection NoSQL détectés
 */
type TypeInjectionNoSql =
    | 'operateur_injection'
    | 'corps_requete_direct'
    | 'javascript_where'
    | 'db_eval'
    | 'aggregation_injection'
    | 'map_reduce_injection'
    | 'mass_assignment_set'
    | 'objectid_injection'
    | 'regex_injection';

/**
 * Représente un sink de requête MongoDB/NoSQL
 */
interface SinkMongoDB {
    nom: string;
    type: TypeInjectionNoSql;
    severite: 'critique' | 'haute' | 'moyenne';
    description: string;
    /** Position de l'argument de filtre/requête (0-indexé) */
    positionFiltre: number;
}

/**
 * Règle de détection d'injection NoSQL — MongoDB
 *
 * Détecte les situations où des données utilisateur non validées sont passées
 * directement aux méthodes de requête MongoDB (find, findOne, updateOne, etc.),
 * permettant l'injection d'opérateurs MongoDB ($gt, $ne, $regex, $where) qui
 * contournent l'authentification ou exposent des données non autorisées.
 *
 * Référence OWASP : A03:2021 – Injection
 * CWE : CWE-943 (Contrôle incorrect des éléments de requête)
 */
export class RegleMongoNoSqlInjection implements RegleSecurite {
    // Identifiants
    id = 'mongo-nosql-injection';
    nom = 'Injection NoSQL — MongoDB';
    description =
        'Détecte le passage de données utilisateur non validées aux méthodes de requête ' +
        'MongoDB, permettant l\'injection d\'opérateurs ($gt, $ne, $where, $regex)';

    // Classification
    categorie = 'InjectionNoSQL';
    severiteParDefaut: Severite = 'CRITIQUE';
    tags = [
        'nosql', 'mongodb', 'injection', 'owasp-a03', 'cwe-943',
        'mongoose', 'operateur', 'authentification-bypass'
    ];

    // Configuration
    active = true;
    priorite = 92;

    // Métadonnées
    idOWASP = 'A03:2021';
    idCWE = 'CWE-943';
    references = [
        'https://owasp.org/www-community/attacks/NoSQL_Injection',
        'https://cheatsheetseries.owasp.org/cheatsheets/Injection_Prevention_Cheat_Sheet.html',
        'https://www.npmjs.com/package/express-mongo-sanitize',
        'https://mongoosejs.com/docs/validation.html',
        'https://portswigger.net/web-security/nosql-injection'
    ];

    // ---------------------------------------------------------------------------
    // Sinks MongoDB — méthodes de requête acceptant un filtre utilisateur
    // ---------------------------------------------------------------------------

    private sinksMongoDB: SinkMongoDB[] = [
        // Méthodes de lecture
        { nom: 'find',           type: 'corps_requete_direct', severite: 'critique', description: 'Model.find() avec corps de requête utilisateur', positionFiltre: 0 },
        { nom: 'findOne',        type: 'corps_requete_direct', severite: 'critique', description: 'Model.findOne() avec filtre utilisateur', positionFiltre: 0 },
        { nom: 'findById',       type: 'objectid_injection',   severite: 'moyenne',  description: 'Model.findById() avec ID utilisateur', positionFiltre: 0 },
        { nom: 'findByIdAndUpdate', type: 'mass_assignment_set', severite: 'haute', description: 'Model.findByIdAndUpdate() avec données utilisateur', positionFiltre: 1 },
        { nom: 'findByIdAndDelete', type: 'corps_requete_direct', severite: 'haute', description: 'Model.findByIdAndDelete() avec ID utilisateur', positionFiltre: 0 },
        { nom: 'findOneAndUpdate',  type: 'mass_assignment_set', severite: 'critique', description: 'Model.findOneAndUpdate() avec filtre/données utilisateur', positionFiltre: 0 },
        { nom: 'findOneAndDelete',  type: 'corps_requete_direct', severite: 'haute', description: 'Model.findOneAndDelete() avec filtre utilisateur', positionFiltre: 0 },
        { nom: 'findOneAndReplace', type: 'corps_requete_direct', severite: 'haute', description: 'Model.findOneAndReplace() avec filtre utilisateur', positionFiltre: 0 },

        // Méthodes de mise à jour
        { nom: 'update',         type: 'corps_requete_direct', severite: 'critique', description: 'collection.update() avec filtre utilisateur', positionFiltre: 0 },
        { nom: 'updateOne',      type: 'corps_requete_direct', severite: 'critique', description: 'collection.updateOne() avec filtre utilisateur', positionFiltre: 0 },
        { nom: 'updateMany',     type: 'corps_requete_direct', severite: 'critique', description: 'collection.updateMany() avec filtre utilisateur', positionFiltre: 0 },
        { nom: 'replaceOne',     type: 'corps_requete_direct', severite: 'haute',    description: 'collection.replaceOne() avec filtre utilisateur', positionFiltre: 0 },

        // Méthodes de suppression
        { nom: 'deleteOne',      type: 'corps_requete_direct', severite: 'critique', description: 'collection.deleteOne() avec filtre utilisateur', positionFiltre: 0 },
        { nom: 'deleteMany',     type: 'corps_requete_direct', severite: 'critique', description: 'collection.deleteMany() avec filtre utilisateur', positionFiltre: 0 },
        { nom: 'remove',         type: 'corps_requete_direct', severite: 'critique', description: 'collection.remove() avec filtre utilisateur', positionFiltre: 0 },

        // Méthodes de comptage
        { nom: 'count',          type: 'corps_requete_direct', severite: 'haute', description: 'collection.count() avec filtre utilisateur', positionFiltre: 0 },
        { nom: 'countDocuments', type: 'corps_requete_direct', severite: 'haute', description: 'collection.countDocuments() avec filtre utilisateur', positionFiltre: 0 },
        { nom: 'estimatedDocumentCount', type: 'corps_requete_direct', severite: 'moyenne', description: 'collection.estimatedDocumentCount() avec filtre utilisateur', positionFiltre: 0 },

        // Agrégation
        { nom: 'aggregate',      type: 'aggregation_injection', severite: 'critique', description: 'collection.aggregate() avec pipeline utilisateur', positionFiltre: 0 },

        // JavaScript côté serveur (très dangereux)
        { nom: 'eval',           type: 'db_eval',               severite: 'critique', description: 'db.eval() — exécution de JavaScript serveur', positionFiltre: 0 },
        { nom: 'mapReduce',      type: 'map_reduce_injection',   severite: 'critique', description: 'collection.mapReduce() avec fonctions utilisateur', positionFiltre: 0 },
        { nom: 'group',          type: 'javascript_where',       severite: 'haute',    description: 'collection.group() avec fonctions utilisateur', positionFiltre: 0 },
    ];

    /** Index rapide par nom de méthode */
    private readonly indexSinks = new Map(this.sinksMongoDB.map(s => [s.nom, s]));

    // ---------------------------------------------------------------------------
    // Sources d'entrée utilisateur
    // ---------------------------------------------------------------------------

    private sourcesEntree = [
        // Express / Koa / Fastify
        'req.body', 'req.query', 'req.params', 'req.headers', 'req.cookies',
        'request.body', 'request.query', 'request.params',
        'ctx.body', 'ctx.query', 'ctx.request.body',
        // GraphQL
        'args', 'context.args', 'info.variableValues',
        // gRPC
        'call.request', 'request.message',
        // Variables génériques
        'userInput', 'userData', 'formData', 'payload',
        'filter', 'query', 'criteria', 'conditions',
    ];

    private patternsVariablesSuspectes: RegExp[] = [
        /^body$/i, /^payload$/i, /^input$/i, /^filter$/i,
        /^query$/i, /^criteria$/i, /^conditions$/i, /^data$/i,
        /userData/i, /userInput/i, /^params$/i, /^args$/i,
        /^req$/i, /^request$/i
    ];

    // ===========================================================================
    // Méthode principale d'analyse
    // ===========================================================================

    analyser(noeud: any, contexteNoeud: NoeudAvecContexte, contexteAnalyse: ContexteAnalyse): Vulnerabilite[] {
        const vulnerabilites: Vulnerabilite[] = [];

        if (t.isCallExpression(noeud)) {
            const vulns = this.analyserAppelFonction(noeud, contexteNoeud, contexteAnalyse);
            vulnerabilites.push(...vulns);
        }

        // Objet littéral avec $where contenant une expression utilisateur
        if (t.isObjectExpression(noeud)) {
            const vuln = this.analyserObjetRequete(noeud, contexteNoeud, contexteAnalyse);
            if (vuln) { vulnerabilites.push(vuln); }
        }

        return vulnerabilites;
    }

    // ===========================================================================
    // Analyse des appels de méthodes MongoDB
    // ===========================================================================

    private analyserAppelFonction(
        appel: t.CallExpression,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): Vulnerabilite[] {
        const vulnerabilites: Vulnerabilite[] = [];
        const nomCourt = this.obtenirNomMethodeCourt(appel.callee);

        const sink = this.indexSinks.get(nomCourt);
        if (!sink) { return vulnerabilites; }

        // createHash(…).update(x) : update() de node:crypto, pas d'une collection
        const objet = t.isMemberExpression(appel.callee) ? appel.callee.object : null;
        if (t.isCallExpression(objet) && /^create(Hash|Hmac|Sign|Verify|(De)?[Cc]ipher(iv)?)$/.test(this.obtenirNomMethodeCourt(objet.callee))) {
            return vulnerabilites;
        }

        const nbArgs = appel.arguments.length;
        if (nbArgs === 0) { return vulnerabilites; }

        // -----------------------------------------------------------------------
        // Cas 1 : L'argument de filtre (position 0) est directement req.body, etc.
        //         Model.find(req.body) — l'objet entier est l'entrée utilisateur
        // -----------------------------------------------------------------------
        const argFiltre = appel.arguments[sink.positionFiltre] as t.Node | undefined;
        if (argFiltre && this.argEstSourceUtilisateur(argFiltre, contexteNoeud, contexteAnalyse)) {
            vulnerabilites.push(
                this.construireVulnerabilite(appel, sink, contexteNoeud, contexteAnalyse,
                    `${sink.description} — l'objet filtre entier est contrôlé par l'utilisateur`)
            );
            return vulnerabilites;
        }

        // -----------------------------------------------------------------------
        // Cas 2 : updateOne({ _id }, { $set: req.body }) — mass assignment via $set
        //         Le 2e argument (données de mise à jour) contient req.body
        // -----------------------------------------------------------------------
        if (
            (sink.nom === 'updateOne' || sink.nom === 'updateMany' || sink.nom === 'update' ||
             sink.nom === 'findOneAndUpdate' || sink.nom === 'findByIdAndUpdate') &&
            nbArgs >= 2
        ) {
            const argUpdate = appel.arguments[1] as t.Node;
            if (this.argContient$SetUtilisateur(argUpdate, contexteNoeud, contexteAnalyse)) {
                const sinkMassAssignment: SinkMongoDB = {
                    ...sink,
                    type: 'mass_assignment_set',
                    description: `${sink.nom}() avec { $set: req.body } — mass assignment via $set`
                };
                vulnerabilites.push(
                    this.construireVulnerabilite(appel, sinkMassAssignment, contexteNoeud, contexteAnalyse,
                        `${sink.description} — le document de mise à jour contient des données utilisateur non filtrées`)
                );
            }
        }

        // -----------------------------------------------------------------------
        // Cas 3 : Agrégation avec pipeline contrôlé
        //         Model.aggregate([{ $match: req.body }]) ou Model.aggregate(req.body)
        // -----------------------------------------------------------------------
        if (sink.type === 'aggregation_injection' && nbArgs > 0) {
            const pipeline = appel.arguments[0] as t.Node;

            // aggregate(req.body) — pipeline entier contrôlé
            if (this.argEstSourceUtilisateur(pipeline, contexteNoeud, contexteAnalyse)) {
                vulnerabilites.push(
                    this.construireVulnerabilite(appel, sink, contexteNoeud, contexteAnalyse,
                        'aggregate() reçoit un pipeline entièrement contrôlé par l\'utilisateur')
                );
                return vulnerabilites;
            }

            // aggregate([{ $match: req.body }, ...]) — stage $match contrôlé
            if (t.isArrayExpression(pipeline)) {
                for (const element of pipeline.elements) {
                    if (element && t.isObjectExpression(element)) {
                        for (const prop of element.properties) {
                            if (
                                t.isObjectProperty(prop) &&
                                t.isStringLiteral(prop.key) &&
                                prop.key.value === '$match' &&
                                this.argEstSourceUtilisateur(prop.value as t.Node, contexteNoeud, contexteAnalyse)
                            ) {
                                vulnerabilites.push(
                                    this.construireVulnerabilite(appel, sink, contexteNoeud, contexteAnalyse,
                                        'Stage $match du pipeline d\'agrégation contrôlé par l\'utilisateur')
                                );
                            }
                        }
                    }
                }
            }
        }

        return vulnerabilites;
    }

    // ===========================================================================
    // Analyse des objets littéraux pour détecter $where / $regex avec entrée utilisateur
    // ===========================================================================

    private analyserObjetRequete(
        objet: t.ObjectExpression,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): Vulnerabilite | null {
        for (const prop of objet.properties) {
            if (!t.isObjectProperty(prop)) { continue; }

            const cle = t.isStringLiteral(prop.key)
                ? prop.key.value
                : t.isIdentifier(prop.key) ? prop.key.name : '';

            // { $where: userInput } — exécution de JavaScript MongoDB
            if (cle === '$where') {
                const valeur = prop.value as t.Node;
                if (
                    this.argEstSourceUtilisateur(valeur, contexteNoeud, contexteAnalyse) ||
                    this.estTemplateLiteralAvecEntree(valeur, contexteNoeud, contexteAnalyse)
                ) {
                    const sinkWhere: SinkMongoDB = {
                        nom: '$where',
                        type: 'javascript_where',
                        severite: 'critique',
                        description: 'Opérateur $where avec expression JavaScript utilisateur — RCE MongoDB possible',
                        positionFiltre: 0
                    };
                    return this.construireVulnerabilite(
                        objet, sinkWhere, contexteNoeud, contexteAnalyse,
                        'Opérateur $where MongoDB avec entrée utilisateur — injection de JavaScript côté serveur'
                    );
                }

                // Template literal dans $where : { $where: `this.password == '${req.body.pass}'` }
                if (t.isTemplateLiteral(valeur) && valeur.expressions.length > 0) {
                    const sinkWhere: SinkMongoDB = {
                        nom: '$where_template',
                        type: 'javascript_where',
                        severite: 'critique',
                        description: 'Opérateur $where avec template literal contenant des données utilisateur',
                        positionFiltre: 0
                    };
                    return this.construireVulnerabilite(
                        objet, sinkWhere, contexteNoeud, contexteAnalyse,
                        'Template literal dans $where — injection JavaScript via interpolation de chaîne'
                    );
                }
            }

            // { $regex: userInput } — injection de regex MongoDB
            if (cle === '$regex') {
                const valeur = prop.value as t.Node;
                if (this.argEstSourceUtilisateur(valeur, contexteNoeud, contexteAnalyse)) {
                    const sinkRegex: SinkMongoDB = {
                        nom: '$regex',
                        type: 'regex_injection',
                        severite: 'haute',
                        description: 'Opérateur $regex avec valeur utilisateur — ReDoS et fuite de données possible',
                        positionFiltre: 0
                    };
                    return this.construireVulnerabilite(
                        objet, sinkRegex, contexteNoeud, contexteAnalyse,
                        'Opérateur $regex MongoDB avec entrée utilisateur — injection de regex et déni de service possible'
                    );
                }
            }
        }
        return null;
    }

    // ===========================================================================
    // Détection du $set contenant des données utilisateur
    // ===========================================================================

    private argContient$SetUtilisateur(
        noeud: t.Node,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): boolean {
        if (!t.isObjectExpression(noeud)) { return false; }
        for (const prop of noeud.properties) {
            if (!t.isObjectProperty(prop)) { continue; }
            const cle = t.isStringLiteral(prop.key)
                ? prop.key.value
                : t.isIdentifier(prop.key) ? prop.key.name : '';
            if (cle === '$set' || cle === '$push' || cle === '$addToSet' || cle === '$pull') {
                if (this.argEstSourceUtilisateur(prop.value as t.Node, contexteNoeud, contexteAnalyse)) {
                    return true;
                }
            }
        }
        return false;
    }

    // ===========================================================================
    // Détection des sources d'entrée utilisateur (taint tracking)
    // ===========================================================================

    private argEstSourceUtilisateur(
        noeud: t.Node,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): boolean {
        // Appel à une fonction du projet qui renvoie une entrée utilisateur : getId(req)
        if (moteurTaintInterFonctions.appelRetourneEntree(noeud, contexteNoeud)) {
            return true;
        }

        // Accès membre : req.body, req.query.username, req.params.id
        if (t.isMemberExpression(noeud)) {
            const nom = this.obtenirNomCompletMembre(noeud);
            if (this.estSourceConnue(nom)) { return true; }
        }

        // Identifiant — vérifier le nom et résoudre dans la portée
        if (t.isIdentifier(noeud)) {
            if (this.estSourceConnue(noeud.name)) { return true; }
            if (this.nomVariableEstSuspect(noeud.name)) { return true; }
            const decl = contexteNoeud.portee.get(noeud.name);
            if (decl) { return this.declarationEstSource(decl, contexteNoeud, contexteAnalyse); }
        }

        // Template literal avec expressions utilisateur
        if (t.isTemplateLiteral(noeud)) {
            return noeud.expressions.some(e =>
                this.argEstSourceUtilisateur(e as t.Node, contexteNoeud, contexteAnalyse)
            );
        }

        // Spread dans un objet : { ...req.body }
        if (t.isSpreadElement(noeud)) {
            return this.argEstSourceUtilisateur(noeud.argument, contexteNoeud, contexteAnalyse);
        }

        // JSON.parse(req.body) — le résultat est de l'entrée utilisateur parsée
        if (t.isCallExpression(noeud)) {
            const nom = this.obtenirNomCompletAppel(noeud.callee);
            if (nom === 'JSON.parse' && noeud.arguments.length > 0) {
                return this.argEstSourceUtilisateur(noeud.arguments[0] as t.Node, contexteNoeud, contexteAnalyse);
            }
        }

        return false;
    }

    private declarationEstSource(
        decl: t.Node,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): boolean {
        if (t.isVariableDeclarator(decl) && decl.init) {
            return this.argEstSourceUtilisateur(decl.init, contexteNoeud, contexteAnalyse);
        }
        return false;
    }

    private estSourceConnue(nom: string): boolean {
        const nomNorm = nom.toLowerCase();
        for (const source of this.sourcesEntree) {
            const sourceNorm = source.toLowerCase();
            if (nomNorm === sourceNorm || nomNorm.startsWith(sourceNorm + '.')) {
                return true;
            }
        }
        return false;
    }

    private nomVariableEstSuspect(nom: string): boolean {
        return this.patternsVariablesSuspectes.some(p => p.test(nom));
    }

    private estTemplateLiteralAvecEntree(
        noeud: t.Node,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): boolean {
        if (!t.isTemplateLiteral(noeud)) { return false; }
        return noeud.expressions.some(e =>
            this.argEstSourceUtilisateur(e as t.Node, contexteNoeud, contexteAnalyse)
        );
    }

    // ===========================================================================
    // Utilitaires AST
    // ===========================================================================

    private obtenirNomCompletMembre(membre: t.MemberExpression): string {
        const parties: string[] = [];
        let courant: t.Node = membre;
        while (t.isMemberExpression(courant)) {
            if (t.isIdentifier(courant.property)) { parties.unshift(courant.property.name); }
            else if (t.isStringLiteral(courant.property)) { parties.unshift(courant.property.value); }
            courant = courant.object;
        }
        if (t.isIdentifier(courant)) { parties.unshift(courant.name); }
        return parties.join('.');
    }

    private obtenirNomCompletAppel(callee: t.Node): string {
        if (t.isIdentifier(callee)) { return callee.name; }
        if (t.isMemberExpression(callee)) { return this.obtenirNomCompletMembre(callee); }
        return '';
    }

    private obtenirNomMethodeCourt(callee: t.Node): string {
        const nomComplet = this.obtenirNomCompletAppel(callee);
        return nomComplet.includes('.') ? nomComplet.split('.').pop()! : nomComplet;
    }

    // ===========================================================================
    // Construction de la vulnérabilité
    // ===========================================================================

    private construireVulnerabilite(
        _noeud: t.Node,
        sink: SinkMongoDB,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse,
        message: string
    ): Vulnerabilite {
        const metadonneesOWASP: MetadonneesOWASP = {
            idOWASP: 'A03:2021',
            categorieOWASP: 'Injection — NoSQL',
            titreOWASP: 'Injection NoSQL',
            descriptionOWASP:
                'L\'injection NoSQL survient lorsque des données utilisateur non validées ' +
                'sont incorporées dans des requêtes MongoDB. Un attaquant peut injecter des ' +
                'opérateurs MongoDB ($gt, $ne, $regex, $where) pour contourner l\'authentification, ' +
                'accéder à des données non autorisées ou exécuter du JavaScript côté serveur.',
            impactPotentiel:
                'Contournement d\'authentification ({"password":{"$ne":null}}), ' +
                'exfiltration de toute la collection, modification ou suppression de données, ' +
                'exécution de JavaScript côté serveur MongoDB ($where — MongoDB < 4.4), ' +
                'déni de service via injection de regex complexes (ReDoS)',
            vecteurAttaque:
                'L\'attaquant envoie POST /login avec body {"username":"admin","password":{"$ne":null}}. ' +
                'Si req.body est passé directement à findOne(), la requête devient ' +
                'db.users.findOne({username:"admin", password:{$ne:null}}) et retourne l\'admin.',
            contreMesures: [
                'Utiliser le middleware express-mongo-sanitize pour supprimer automatiquement les opérateurs',
                'Extraire et valider explicitement chaque champ : { username: String(req.body.username) }',
                'Définir un schéma Mongoose strict et ne jamais passer req.body directement aux requêtes',
                'Utiliser l\'opérateur $eq explicitement pour les comparaisons : { field: { $eq: valeur } }',
                'Valider le format ObjectId avant usage comme _id avec mongoose.isValidObjectId()',
                'Désactiver l\'exécution JavaScript dans MongoDB : --noscripting'
            ]
        };

        const ressources: RessourceApprentissage[] = [
            {
                titre: 'OWASP – NoSQL Injection',
                url: 'https://owasp.org/www-community/attacks/NoSQL_Injection',
                type: 'documentation'
            },
            {
                titre: 'express-mongo-sanitize — Middleware de protection',
                url: 'https://www.npmjs.com/package/express-mongo-sanitize',
                type: 'documentation'
            },
            {
                titre: 'PortSwigger – NoSQL Injection',
                url: 'https://portswigger.net/web-security/nosql-injection',
                type: 'tutoriel'
            },
            {
                titre: 'Mongoose Validation',
                url: 'https://mongoosejs.com/docs/validation.html',
                type: 'documentation'
            }
        ];

        const ligneCode = contexteAnalyse.contenu.split('\n')[contexteNoeud.position.debut.ligne - 1]?.trim() ?? '';
        const severite: Severite = sink.severite === 'critique' ? 'CRITIQUE' :
                                   sink.severite === 'haute' ? 'HAUTE' : 'MOYENNE';
        const confidence = sink.severite === 'critique' ? 90 :
                           sink.severite === 'haute' ? 85 : 75;

        const vuln = creerVulnerabilite({
            idRegle: this.id,
            nom: `${this.nom} — ${this.obtenirNomType(sink.type)}`,
            categorie: this.categorie,
            severite,
            confidence,
            fichier: contexteAnalyse.fichier,
            ligne: contexteNoeud.position.debut.ligne,
            colonne: contexteNoeud.position.debut.colonne,
            endLigne: contexteNoeud.position.fin.ligne,
            endColonne: contexteNoeud.position.fin.colonne,
            message,
            descriptionDetaillee: this.obtenirDescriptionDetaillee(sink.type),
            impactSecurite: this.obtenirImpact(sink.type),
            scenarioAttaque: this.obtenirScenarioAttaque(sink.type),
            contexteCode: ligneCode,
            codeVulnerable: ligneCode,
            codeSecurise: this.obtenirExempleSecurise(sink.type),
            metadonneesOWASP,
            ressources,
            complexiteExploitation: sink.type === 'corps_requete_direct' ? 'FAIBLE' : 'MOYENNE',
            impactMetier: 'ELEVE',
            cvssScore: sink.severite === 'critique' ? 9.0 : 7.5
        });

        vuln.correction = this.genererCorrection(vuln) ?? undefined;
        vuln.correctionsAlternatives = this.genererCorrectionsAlternatives(sink.type);

        return vuln;
    }

    // ===========================================================================
    // Descriptions, impacts, scénarios et exemples sécurisés
    // ===========================================================================

    private obtenirNomType(type: TypeInjectionNoSql): string {
        switch (type) {
            case 'operateur_injection':   return 'Injection d\'opérateur MongoDB ($gt, $ne)';
            case 'corps_requete_direct':  return 'Corps de requête passé directement à MongoDB';
            case 'javascript_where':      return 'Injection JavaScript via $where';
            case 'db_eval':               return 'Exécution JavaScript via db.eval()';
            case 'aggregation_injection': return 'Injection dans le pipeline d\'agrégation';
            case 'map_reduce_injection':  return 'Injection via mapReduce()';
            case 'mass_assignment_set':   return 'Mass assignment via $set';
            case 'objectid_injection':    return 'Injection via ObjectId malformé';
            case 'regex_injection':       return 'Injection de regex ($regex) — ReDoS';
            default:                      return 'Injection NoSQL';
        }
    }

    private obtenirDescriptionDetaillee(type: TypeInjectionNoSql): string {
        switch (type) {
            case 'corps_requete_direct':
                return (
                    'L\'objet req.body (ou req.query) est passé directement comme filtre MongoDB. ' +
                    'Un attaquant peut envoyer un objet JSON contenant des opérateurs MongoDB ' +
                    '({"password":{"$ne":null}}) pour contourner l\'authentification ou récupérer ' +
                    'tous les documents d\'une collection. Les frameworks comme Express parsent ' +
                    'automatiquement le JSON en objet JavaScript, permettant l\'injection d\'opérateurs.'
                );
            case 'javascript_where':
                return (
                    'L\'opérateur $where permet d\'exécuter du JavaScript arbitraire sur le serveur ' +
                    'MongoDB pour filtrer des documents. Si la valeur est contrôlée par l\'utilisateur, ' +
                    'un attaquant peut injecter du JavaScript malveillant : ' +
                    '"this.password == \'x\' || \'1\'==\'1\'" retourne tous les documents. ' +
                    'Sur MongoDB < 4.4, cela peut aussi mener à un déni de service.'
                );
            case 'db_eval':
                return (
                    'db.eval() exécute du JavaScript arbitraire directement sur le serveur MongoDB ' +
                    'avec les permissions du processus mongod. Cette commande est désactivée par défaut ' +
                    'depuis MongoDB 4.2 mais peut être présente dans des configurations héritées. ' +
                    'Un attaquant peut exécuter des commandes d\'administration ou accéder à toutes les collections.'
                );
            case 'aggregation_injection':
                return (
                    'Le pipeline d\'agrégation MongoDB permet des transformations complexes. ' +
                    'Passer req.body comme pipeline entier ou comme filtre $match permet à un ' +
                    'attaquant de modifier les étapes du pipeline, injecter des stages non autorisés ' +
                    '($lookup vers d\'autres collections, $out pour écrire des fichiers) ou ' +
                    'exécuter du JavaScript via $function (MongoDB 4.4+).'
                );
            case 'mass_assignment_set':
                return (
                    'Passer req.body directement à { $set: req.body } dans updateOne/updateMany ' +
                    'permet à un attaquant de modifier des champs sensibles non exposés dans l\'API : ' +
                    'isAdmin, role, verified, balance, etc. L\'attaquant envoie simplement ces champs ' +
                    'dans le body pour s\'élever en privilèges ou modifier des données critiques.'
                );
            case 'objectid_injection':
                return (
                    'Passer req.params.id directement à findById() sans validation peut causer ' +
                    'des erreurs d\'application si l\'ID n\'est pas un ObjectId valide (24 hex chars). ' +
                    'Un attaquant peut aussi injecter un objet {"$gt":""} via des parseurs de query ' +
                    'strings si l\'ID est récupéré depuis req.query plutôt que req.params.'
                );
            case 'regex_injection':
                return (
                    'L\'opérateur $regex MongoDB avec une valeur utilisateur permet deux attaques : ' +
                    '1) ReDoS : une regex catastrophique comme "^(a+)+$" peut bloquer le thread MongoDB. ' +
                    '2) Énumération : {"field":{"$regex":"^a"}} permet de deviner les valeurs ' +
                    'caractère par caractère (attaque similaire au Blind SQL Injection).'
                );
            case 'map_reduce_injection':
                return (
                    'mapReduce() accepte des fonctions JavaScript en paramètres. Si les fonctions ' +
                    'map ou reduce sont construites à partir de données utilisateur (chaîne évaluée), ' +
                    'un attaquant peut exécuter du JavaScript arbitraire dans le contexte MongoDB.'
                );
            default:
                return 'Données utilisateur non validées utilisées dans une requête MongoDB — injection d\'opérateurs possible.';
        }
    }

    private obtenirImpact(type: TypeInjectionNoSql): string {
        switch (type) {
            case 'corps_requete_direct':
                return 'Contournement d\'authentification, accès à tous les documents d\'une collection, exfiltration massive de données.';
            case 'javascript_where':
            case 'db_eval':
                return 'Exécution de JavaScript côté serveur MongoDB, accès à toutes les collections, déni de service.';
            case 'aggregation_injection':
                return 'Accès aux collections non autorisées via $lookup, écriture de fichiers via $out, exécution de code via $function.';
            case 'mass_assignment_set':
                return 'Élévation de privilèges (isAdmin=true), modification de données critiques (balance, role, verified).';
            case 'regex_injection':
                return 'Déni de service (ReDoS), énumération de données sensibles caractère par caractère.';
            default:
                return 'Accès non autorisé aux données, contournement de contrôles d\'accès, modification de données.';
        }
    }

    private obtenirScenarioAttaque(type: TypeInjectionNoSql): string {
        switch (type) {
            case 'corps_requete_direct':
                return (
                    'L\'attaquant envoie POST /api/login avec Content-Type: application/json et body : ' +
                    '{"username":"admin","password":{"$ne":null}}. ' +
                    'Si le serveur exécute User.findOne(req.body), la requête MongoDB devient ' +
                    'db.users.findOne({username:"admin",password:{$ne:null}}) et retourne le compte admin ' +
                    'sans connaître son mot de passe. L\'attaquant est authentifié en tant qu\'administrateur.'
                );
            case 'javascript_where':
                return (
                    'L\'attaquant envoie body avec password: "x\'; return true; var dummy=\'" ou ' +
                    'un template literal interpolant cette valeur dans $where. La requête MongoDB ' +
                    'exécute this.password == \'x\'; return true; var dummy=\'\' qui retourne true ' +
                    'pour tous les documents, contournant l\'authentification.'
                );
            case 'aggregation_injection':
                return (
                    'L\'attaquant envoie un pipeline modifié : [{"$match":{}},{"$lookup":' +
                    '{"from":"users","localField":"_id","foreignField":"_id","as":"users"}}]. ' +
                    'Via le stage $lookup injecté, il accède à la collection users complète ' +
                    'depuis un endpoint d\'agrégation sur une autre collection.'
                );
            case 'mass_assignment_set':
                return (
                    'L\'attaquant envoie PATCH /api/profile avec body : ' +
                    '{"nom":"Alice","isAdmin":true,"role":"admin","balance":999999}. ' +
                    'Si le serveur exécute User.updateOne({_id},{$set:req.body}), ' +
                    'tous les champs — y compris isAdmin et role — sont mis à jour en base. ' +
                    'L\'attaquant devient administrateur sans action supplémentaire.'
                );
            case 'regex_injection':
                return (
                    'L\'attaquant effectue 26 requêtes GET /api/users?email[$regex]=^a, ^b, ..., ^z ' +
                    'pour identifier quelle lettre commence les emails. Il répète le processus ' +
                    'pour chaque caractère suivant et reconstitue les emails complets en ' +
                    '~200 requêtes (Binary search sur l\'alphabet).'
                );
            case 'objectid_injection':
                return (
                    'L\'attaquant envoie GET /api/user?id[$gt]= (chaîne vide). Express-qs parse cela ' +
                    'en {id: {$gt: ""}}. La requête findById({$gt:""}) retourne le premier document ' +
                    'dont l\'_id est supérieur à une chaîne vide — soit le premier utilisateur en base.'
                );
            default:
                return 'L\'attaquant injecte des opérateurs MongoDB dans les paramètres de requête pour contourner les contrôles d\'accès.';
        }
    }

    private obtenirExempleSecurise(type: TypeInjectionNoSql): string {
        switch (type) {
            case 'corps_requete_direct':
                return [
                    "import mongoSanitize from 'express-mongo-sanitize';",
                    '',
                    'app.use(mongoSanitize());',
                    '',
                    'async function login(req: Request, res: Response) {',
                    '    const { username, password } = req.body;',
                    '    const user = await User.findOne({',
                    '        username: { $eq: String(username) },',
                    '    });',
                    '    if (!user || !await bcrypt.compare(password, user.passwordHash)) {',
                    '        return res.status(401).json({ error: \'Identifiants invalides\' });',
                    '    }',
                    '    res.json({ token: genererToken(user) });',
                    '}'
                ].join('\n');
            case 'mass_assignment_set':
                return [
                    'const { nom, email, bio } = req.body;',
                    '',
                    'const miseAJour: Partial<IUser> = {};',
                    'if (typeof nom === \'string\') miseAJour.nom = nom.trim().substring(0, 100);',
                    'if (typeof email === \'string\') miseAJour.email = email.toLowerCase();',
                    'if (typeof bio === \'string\') miseAJour.bio = bio.substring(0, 500);',
                    '',
                    'await User.updateOne({ _id: userId }, { $set: miseAJour });'
                ].join('\n');
            case 'javascript_where':
                return [
                    'const minAge = parseInt(req.body.minAge, 10);',
                    'if (isNaN(minAge) || minAge < 0 || minAge > 150) {',
                    '    throw new Error(\'Age invalide\');',
                    '}',
                    'const users = await User.find({ age: { $gt: minAge } });'
                ].join('\n');
            case 'aggregation_injection':
                return [
                    'const { categorie, dateDebut } = req.query;',
                    '',
                    'const pipeline = [',
                    '    { $match: {',
                    '        categorie: { $eq: String(categorie) },',
                    '        date: { $gte: new Date(String(dateDebut)) }',
                    '    }},',
                    '    { $group: { _id: \'$auteur\', total: { $sum: 1 } } },',
                    '    { $sort: { total: -1 } }',
                    '];',
                    'const résultats = await Article.aggregate(pipeline);'
                ].join('\n');
            case 'objectid_injection':
                return [
                    "import mongoose from 'mongoose';",
                    '',
                    'function validerObjectId(id: string): mongoose.Types.ObjectId {',
                    '    if (!mongoose.isValidObjectId(id)) {',
                    '        throw new Error(`ID invalide : ${id}`);',
                    '    }',
                    '    return new mongoose.Types.ObjectId(id);',
                    '}',
                    '',
                    'const objectId = validerObjectId(req.params.id);',
                    'const document = await Model.findById(objectId);'
                ].join('\n');
            case 'regex_injection':
                return [
                    'function échapperRegex(str: string): string {',
                    '    return str.replace(/[.*+?^${}()|[\\]\\\\]/g, \'\\\\$&\');',
                    '}',
                    '',
                    'const rechercheRaw = String(req.query.search).substring(0, 100);',
                    'const rechercheÉchappée = échapperRegex(rechercheRaw);',
                    '',
                    'const résultats = await Product.find({',
                    '    nom: { $regex: rechercheÉchappée, $options: \'i\' }',
                    '});'
                ].join('\n');
            default:
                return [
                    "import mongoSanitize from 'express-mongo-sanitize';",
                    "import { z } from 'zod';",
                    '',
                    'app.use(mongoSanitize());',
                    '',
                    'const schéma = z.object({ /* champs attendus */ });',
                    'const données = schéma.parse(req.body);'
                ].join('\n');
        }
    }

    // ===========================================================================
    // Génération des corrections
    // ===========================================================================

    genererCorrection(vulnerabilite: Vulnerabilite, _proprieteDangereuse?: any): Correction | null {
        const nom = vulnerabilite.nom.toLowerCase();

        if (nom.includes('mass assignment') || nom.includes('$set')) {
            return {
                description: 'Extraire explicitement les champs autorisés au lieu de passer req.body à $set',
                code: [
                    'const { nom, email } = req.body;',
                    'await Model.updateOne(',
                    '    { _id: mongoose.Types.ObjectId(req.params.id) },',
                    '    { $set: { nom: String(nom), email: String(email) } }',
                    ');'
                ].join('\n'),
                type: 'remplacement',
                position: { ligne: vulnerabilite.ligne, colonne: vulnerabilite.colonne }
            };
        }

        if (nom.includes('where') || nom.includes('eval') || nom.includes('javascript')) {
            return {
                description: 'Remplacer $where par des opérateurs MongoDB standards',
                code: [
                    'const valeur = String(req.body.valeur).substring(0, 200);',
                    'const résultat = await Model.find({ champ: { $eq: valeur } });'
                ].join('\n'),
                type: 'remplacement',
                position: { ligne: vulnerabilite.ligne, colonne: vulnerabilite.colonne }
            };
        }

        // Correction par défaut : middleware + extraction explicite
        return {
            description: 'Ajouter express-mongo-sanitize et extraire les champs explicitement',
            code: [
                "import mongoSanitize from 'express-mongo-sanitize';",
                '',
                'app.use(mongoSanitize());',
                '',
                'const { username } = req.body;',
                'const résultat = await Model.findOne({',
                '    username: { $eq: String(username) }',
                '});'
            ].join('\n'),
            type: 'remplacement',
            position: { ligne: vulnerabilite.ligne, colonne: vulnerabilite.colonne }
        };
    }

    private genererCorrectionsAlternatives(type: TypeInjectionNoSql): Correction[] {
        const corrections: Correction[] = [];

        // Alternative 1 : Validation Zod stricte avant toute requête
        corrections.push({
            description: 'Validation Zod stricte avec typage fort avant toute requête MongoDB',
            code: [
                `import { z } from 'zod';`,
                ``,
                `const schemaRecherche = z.object({`,
                `  username: z.string().min(1).max(50).regex(/^[a-zA-Z0-9._-]+$/),`,
                `  email: z.string().email().optional(),`,
                `  role: z.enum(['user', 'admin', 'moderator']).optional(),`,
                `  actif: z.boolean().optional()`,
                `}).strict();`,
                ``,
                `const filtres = schemaRecherche.parse(req.body);`,
                ``,
                `const utilisateurs = await User.find({`,
                `  username: { $eq: filtres.username },`,
                `  ...(filtres.role && { role: { $eq: filtres.role } }),`,
                `  ...(filtres.actif !== undefined && { actif: filtres.actif })`,
                `}).select('-motDePasse -__v').limit(100);`
            ].join('\n'),
            type: 'remplacement'
        });

        // Alternative 2 : Schéma Mongoose typé avec validation intégrée
        corrections.push({
            description: 'Schéma Mongoose avec validation intégrée — première ligne de défense contre les injections',
            code: [
                `import mongoose, { Schema, Document } from 'mongoose';`,
                ``,
                `interface IUtilisateur extends Document {`,
                `  username: string;`,
                `  email: string;`,
                `  role: 'user' | 'admin';`,
                `  createdAt: Date;`,
                `}`,
                ``,
                `const schemaUtilisateur = new Schema<IUtilisateur>({`,
                `  username: {`,
                `    type: String,`,
                `    required: true,`,
                `    minlength: 2,`,
                `    maxlength: 50,`,
                `    match: /^[a-zA-Z0-9._-]+$/`,
                `  },`,
                `  email: { type: String, required: true, lowercase: true },`,
                `  role: { type: String, enum: ['user', 'admin'], default: 'user' }`,
                `}, {`,
                `  strict: true,`,
                `  timestamps: true`,
                `});`,
                ``,
                `const User = mongoose.model<IUtilisateur>('User', schemaUtilisateur);`,
                ``,
                `await User.findOneAndUpdate(`,
                `  { _id: new mongoose.Types.ObjectId(req.params.id) },`,
                `  { $set: { username: filtres.username } },`,
                `  { new: true, runValidators: true }`,
                `);`
            ].join('\n'),
            type: 'remplacement'
        });

        // Alternative 3 : express-mongo-sanitize middleware
        if (type === 'corps_requete_direct' || type === 'operateur_injection') {
            corrections.push({
                description: 'express-mongo-sanitize : middleware global qui supprime les opérateurs $ et . des entrées',
                code: [
                    `import mongoSanitize from 'express-mongo-sanitize';`,
                    ``,
                    `app.use(mongoSanitize({`,
                    `  replaceWith: '_',`,
                    `  allowDots: false,`,
                    `  onSanitizeError: (req, res) => {`,
                    `    res.status(400).json({ error: 'Caractères non autorisés dans la requête' });`,
                    `  }`,
                    `}));`
                ].join('\n'),
                type: 'insertion'
            });
        }

        // Alternative 4 : $where et JavaScript MongoDB désactivés
        if (type === 'javascript_where' || type === 'map_reduce_injection') {
            corrections.push({
                description: 'Désactiver le moteur JavaScript MongoDB côté serveur (protège contre $where, mapReduce)',
                code: [
                    `security:`,
                    `  javascriptEnabled: false`,
                    ``,
                    `await User.find({ age: { $gt: 18, $lt: 100 } });`
                ].join('\n'),
                type: 'insertion'
            });
        }

        // Alternative 5 : Pipeline d'agrégation statique
        if (type === 'aggregation_injection') {
            corrections.push({
                description: 'Pipeline d\'agrégation entièrement statique — seuls des scalaires validés en paramètres',
                code: [
                    `import { z } from 'zod';`,
                    `import mongoose from 'mongoose';`,
                    ``,
                    `const schemaFiltreAgg = z.object({`,
                    `  dateDebut: z.coerce.date(),`,
                    `  dateFin: z.coerce.date(),`,
                    `  triPar: z.enum(['total', 'date', 'nom']).default('total'),`,
                    `  limite: z.coerce.number().int().min(1).max(200).default(50)`,
                    `});`,
                    ``,
                    `const params = schemaFiltreAgg.parse(req.query);`,
                    ``,
                    `const CHAMPS_TRI: Record<string, string> = {`,
                    `  'total': 'total',`,
                    `  'date': 'createdAt',`,
                    `  'nom': 'auteur'`,
                    `};`,
                    ``,
                    `const pipeline: mongoose.PipelineStage[] = [`,
                    `  { $match: {`,
                    `    createdAt: { $gte: params.dateDebut, $lte: params.dateFin },`,
                    `    actif: true`,
                    `  }},`,
                    `  { $group: { _id: '$auteur', total: { $sum: 1 } } },`,
                    `  { $sort: { [CHAMPS_TRI[params.triPar]]: -1 } },`,
                    `  { $limit: params.limite }`,
                    `];`,
                    ``,
                    `const resultats = await Model.aggregate(pipeline);`
                ].join('\n'),
                type: 'remplacement'
            });
        }

        // Alternative 6 : Projection explicite + least-privilege
        corrections.push({
            description: 'Toujours utiliser une projection explicite et un compte DB en lecture seule si possible',
            code: [
                `const user = await User.findOne(`,
                `  { username: { $eq: username } },`,
                `  { _id: 1, username: 1, email: 1, role: 1 }`,
                `).select('-motDePasse -tokenReset -__v');`
            ].join('\n'),
            type: 'remplacement'
        });

        return corrections;
    }
}

// Export singleton
export const regleMongoNoSqlInjection = new RegleMongoNoSqlInjection();
export default regleMongoNoSqlInjection;
