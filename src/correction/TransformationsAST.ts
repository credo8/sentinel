import traverse, { NodePath } from '@babel/traverse';
import * as t from '@babel/types';
import { ParseurAST } from '../analyseur/ParseurAST';

/** Remplacement de code.slice(debut, fin) par texte */
export interface Modification {
    debut: number;
    fin: number;
    texte: string;
}

export type OptionCorrection = 'textcontent' | 'escape-html' | 'dompurify' | 'env' | 'secret-manager';

type Transformation = (chemin: NodePath<t.Node>, code: string, ligne: number, option?: OptionCorrection) => Modification[] | null;

const parseur = new ParseurAST();
const VALIDATION_NEST = 'whitelist: true, forbidNonWhitelisted: true, transform: true';
const CLES_PROTOTYPE = `['__proto__', 'prototype', 'constructor']`;

/**
 * Transformations par règle. Principe : ne modifier que l'expression dangereuse,
 * et renvoyer null plutôt que d'inventer du code quand le cas n'est pas maîtrisé.
 */
const transformations: Array<{ regle: RegExp; transformer: Transformation }> = [
    { regle: /secrets-hardcodes|^semgrep-.*(secret|api_?key|token|password)/, transformer: corrigerSecret },
    { regle: /xss/, transformer: corrigerXss },
    { regle: /crypto-faible/, transformer: corrigerCrypto },
    { regle: /prisma-raw-unsafe/, transformer: corrigerPrisma },
    { regle: /mongo-nosql-injection/, transformer: corrigerMongo },
    { regle: /path-traversal/, transformer: corrigerChemin },
    { regle: /command-injection/, transformer: corrigerCommande },
    { regle: /prototype-pollution/, transformer: corrigerPrototype },
    { regle: /prompt-injection-ia/, transformer: corrigerPrompt },
    { regle: /next-open-redirect/, transformer: corrigerRedirection },
    { regle: /nest-validation-manquante/, transformer: corrigerNest },
    { regle: /ssrf/, transformer: corrigerSsrf },
    { regle: /(?<!no)sql/, transformer: corrigerSql }
];

/** Calcule les modifications corrigeant la vulnérabilité située à `ligne` (1-based), ou null */
export function genererModifications(
    idRegle: string,
    code: string,
    ligne: number,
    option?: OptionCorrection
): Modification[] | null {
    const id = idRegle.toLowerCase();
    const transformer = transformations.find((r) => r.regle.test(id))?.transformer;
    if (!transformer) { return null; }

    let resultat: { modifications: Modification[]; priorite: number } | null = null;
    try {
        traverse(parseur.parser(code), {
            enter(chemin) {
                const modifications = transformer(chemin, code, ligne, option);
                if (!modifications) { return; }
                // Préférer le nœud qui commence sur la ligne signalée, puis le plus petit
                const { start, end, loc } = chemin.node;
                const priorite = (loc?.start.line === ligne ? 0 : 1e9) + (end! - start!);
                if (!resultat || priorite < resultat.priorite) {
                    resultat = { modifications, priorite };
                }
            }
        });
    } catch {
        return null; // code non analysable : ne rien modifier
    }

    const modifications = (resultat as { modifications: Modification[] } | null)?.modifications;
    return modifications && preserveSyntaxe(code, modifications) ? modifications : null;
}

export function appliquerModifications(code: string, modifications: Modification[]): string {
    return [...modifications]
        .sort((a, b) => b.debut - a.debut || b.fin - a.fin)
        .reduce((texte, m) => texte.slice(0, m.debut) + m.texte + texte.slice(m.fin), code);
}

/** Nombre de lignes ajoutées (ou retirées) avant le contenu de `ligne` (1-based) */
export function decalageLignes(code: string, modifications: Modification[], ligne: number): number {
    const lignes = code.split('\n');
    const debut = lignes.slice(0, ligne - 1).reduce((n, l) => n + l.length + 1, 0) + lignes[ligne - 1].search(/\S|$/);
    const sauts = (texte: string): number => texte.split('\n').length - 1;
    return modifications
        .filter((m) => m.debut <= debut)
        .reduce((n, m) => n + sauts(m.texte) - sauts(code.slice(m.debut, m.fin)), 0);
}

/** Vrai si les modifications n'introduisent aucune erreur de syntaxe ni redéclaration */
export function preserveSyntaxe(code: string, modifications: Modification[]): boolean {
    const erreurs = (source: string): number => {
        try { return (parseur.parser(source) as { errors?: unknown[] } | null)?.errors?.length ?? 0; } catch { return Infinity; }
    };
    return erreurs(appliquerModifications(code, modifications)) <= erreurs(code);
}

// ---------------------------------------------------------------------------
// Transformations
// ---------------------------------------------------------------------------

function corrigerSql(chemin: NodePath<t.Node>, code: string, ligne: number): Modification[] | null {
    const appel = chemin.node;
    if (!t.isCallExpression(appel) || !/^(query|execute|run|all|get|each|raw)$/.test(nomMethode(appel))) { return null; }
    // Des paramètres ou options existent déjà : fusionner serait hasardeux
    if (t.isArrayExpression(appel.arguments[1]) || t.isObjectExpression(appel.arguments[1])) { return null; }

    const source = resoudreArgument(chemin, ligne);
    // shortcut: le style $1 n'est reconnu que si le fichier importe pg, à étendre si le client est partagé
    const postgres = /['"]pg['"]/.test(code);
    const requete = source && parametrerSql(source.valeur, code, (i) => postgres ? `$${i + 1}` : '?');
    if (!source || !requete) { return null; }

    const { sql, parametres } = requete;
    const litteral = /['\n]/.test(sql) ? `\`${sql}\`` : `'${sql}'`;
    const fin = appel.arguments[0].end!;
    const liste = `, [${parametres.join(', ')}]`;
    return source.valeur === appel.arguments[0]
        ? [{ debut: source.valeur.start!, fin, texte: litteral + liste }]
        : [remplacer(source.valeur, litteral), { debut: fin, fin, texte: liste }];
}

function corrigerPrisma(chemin: NodePath<t.Node>, code: string, ligne: number): Modification[] | null {
    const appel = chemin.node;
    if (!t.isCallExpression(appel) || !t.isMemberExpression(appel.callee) || appel.arguments.length !== 1) { return null; }
    const methode = nomMethode(appel);
    if (!/^\$(query|execute)RawUnsafe$/.test(methode) || !couvre(appel, ligne)) { return null; }

    // Les paramètres restent dans le template : Prisma les lie lui-même
    const requete = parametrerSql(appel.arguments[0], code, (_, parametre) => `\${${parametre}}`);
    return requete && [
        remplacer(appel.callee.property, methode.replace('Unsafe', '')),
        { debut: (appel.typeParameters ?? appel.callee).end!, fin: appel.end!, texte: `\`${requete.sql}\`` }
    ];
}

function corrigerCommande(chemin: NodePath<t.Node>, code: string, ligne: number): Modification[] | null {
    const appel = chemin.node;
    if (!t.isCallExpression(appel) || !/^exec(Sync)?$/.test(nomMethode(appel))) { return null; }
    const source = resoudreArgument(chemin, ligne);
    if (!source) { return null; }

    const methode = `execFile${nomMethode(appel).slice(4)}`;
    const appelant = t.isMemberExpression(appel.callee)
        ? remplacer(appel.callee.property, methode)
        : remplacer(appel.callee, `require('child_process').${methode}`);
    const morceaux = decomposer(source.valeur);

    // Commande entièrement dynamique : seule une liste blanche est sûre
    if (morceaux.every((m) => typeof m !== 'string')) {
        const liste = nomLibre(chemin, 'COMMAND_ALLOWLIST');
        const commande = nomLibre(chemin, 'safeCommand');
        const garde = insererAvant(chemin, code, [
            `const ${liste} = new Map([['exemple', '/chemin/absolu/commande']]); // À compléter : commandes autorisées`,
            `const ${commande} = ${liste}.get(String(${extrait(source.valeur, code)} || ''));`,
            `if (!${commande}) throw new Error('Commande non autorisée');`
        ]);
        const options = t.isObjectExpression(appel.arguments[1]) ? ', []' : ', [], { shell: false }';
        return garde && [garde, appelant, remplacer(appel.arguments[0], commande + options)];
    }

    // Commande fixe avec arguments dynamiques : exécutable + tableau d'arguments, sans shell
    const { texte, expressions } = marquer(morceaux);
    if (/[|&;<>`$()\\\n*?~]/.test(texte)) { return null; }
    const [executable, ...args] = (texte.match(/"[^"]*"|'[^']*'|\S+/g) ?? [])
        .map((mot) => reconstruire(mot.replace(/^(['"])(.*)\1$/, '$2'), expressions, code, true));
    if (!executable?.startsWith("'")) { return null; }

    const modifications = [appelant, remplacer(appel.arguments[0], `${executable}, [${args.join(', ')}]`)];
    if (source.instruction) {
        const { debut, fin } = ligneEntiere(source.instruction, code);
        modifications.push({ debut, fin, texte: '' });
    }
    return modifications;
}

function corrigerChemin(chemin: NodePath<t.Node>, code: string, ligne: number): Modification[] | null {
    const noeud = chemin.node;
    if (!couvre(noeud, ligne) || /basename\(/.test(extrait(noeud, code))) { return null; }
    const isoler = (n: t.Node, objet = `require('path')`): string => `${objet}.basename(String(${extrait(n, code)} || ''))`;

    if (t.isCallExpression(noeud) && t.isMemberExpression(noeud.callee)) {
        const objet = extrait(noeud.callee.object, code);
        const methode = nomMethode(noeud);
        if (objet === 'path' && /^(join|resolve)$/.test(methode)) {
            const dynamiques = noeud.arguments.filter(lectureRequete);
            const cibles = dynamiques.length > 0 ? dynamiques : noeud.arguments.slice(-1).filter((a) => !t.isStringLiteral(a));
            return cibles.length > 0 && !cibles.some((c) => t.isSpreadElement(c))
                ? cibles.map((c) => remplacer(c, isoler(c, objet)))
                : null;
        }
        // Chemin fourni tel quel par la requête : le confiner au dossier courant
        if (/^(fs|fsp|promises|res)$/.test(objet.split('.').pop()!) && /file|stream|exists|unlink|readdir|download/i.test(methode)
            && noeud.arguments[0] && lectureRequete(noeud.arguments[0])) {
            return [remplacer(noeud.arguments[0], `require('path').join(process.cwd(), ${isoler(noeud.arguments[0])})`)];
        }
        return null;
    }

    if (t.isTemplateLiteral(noeud) || (t.isBinaryExpression(noeud, { operator: '+' }) && !t.isBinaryExpression(chemin.parent, { operator: '+' }))) {
        const morceaux = decomposer(noeud);
        const dynamiques = morceaux.filter((m): m is t.Node => typeof m !== 'string');
        const contientDossier = morceaux.some((m) => typeof m === 'string' && /[\\/]/.test(m) && !/^\w+:\/\//.test(m));
        return contientDossier && dynamiques.length === 1 ? [remplacer(dynamiques[0], isoler(dynamiques[0]))] : null;
    }
    return null;
}

function corrigerSsrf(chemin: NodePath<t.Node>, code: string, ligne: number): Modification[] | null {
    const appel = chemin.node;
    if (!t.isCallExpression(appel) || !couvre(appel, ligne)) { return null; }
    const nom = extrait(appel.callee, code);
    const url = appel.arguments[0];
    if (!/^(fetch|axios|got|request|https?)(\.\w+)?$/.test(nom) || !url || t.isStringLiteral(url) || t.isObjectExpression(url)) { return null; }

    const hotes = nomLibre(chemin, 'ALLOWED_HOSTS');
    const analysee = nomLibre(chemin, 'parsedUrl');
    const garde = insererAvant(chemin, code, [
        `const ${hotes} = new Set(['api.example.com']); // À compléter : hôtes autorisés`,
        `const ${analysee} = new URL(String(${extrait(url, code)}));`,
        `if (${analysee}.protocol !== 'https:' || !${hotes}.has(${analysee}.hostname)) throw new Error('URL non autorisée');`
    ]);
    // Une redirection permettrait de quitter l'hôte autorisé
    const options = appel.arguments.length > 1 ? ''
        : nom === 'fetch' ? `, { redirect: 'error' }`
        : /^axios(\.(get|delete|head))?$/.test(nom) ? ', { maxRedirects: 0 }' : '';
    return garde && [garde, remplacer(url, `${analysee}.toString()${options}`)];
}

function corrigerMongo(chemin: NodePath<t.Node>, code: string, ligne: number): Modification[] | null {
    const appel = chemin.node;
    if (!t.isCallExpression(appel) || !couvre(appel, ligne)) { return null; }
    const filtre = appel.arguments[0];
    const methode = nomMethode(appel);

    if (t.isObjectExpression(filtre) && /^(find|count|update|delete|replace)/.test(methode)) {
        const champs = filtre.properties.filter((p): p is t.ObjectProperty =>
            t.isObjectProperty(p) && !p.computed && !extrait(p.key, code).includes('$')
            && (t.isIdentifier(p.value) || t.isMemberExpression(p.value)));
        return champs.length > 0
            ? champs.map((p) => remplacer(p, `${extrait(p.key, code)}: { $eq: ${extrait(p.value, code)} }`))
            : null;
    }
    // Lecture seule : sur une suppression, un filtre vidé de ses opérateurs toucherait tous les documents
    if (/^(find|findOne|countDocuments)$/.test(methode) && (t.isIdentifier(filtre) || t.isMemberExpression(filtre))) {
        const nom = nomLibre(chemin, 'safeFilter');
        const garde = insererAvant(chemin, code, [
            `const ${nom} = Object.fromEntries(Object.entries(${extrait(filtre, code)} || {})`,
            `  .filter(([cle]) => !cle.startsWith('$')).map(([cle, valeur]) => [cle, { $eq: valeur }]));`
        ]);
        return garde && [garde, remplacer(filtre, nom)];
    }
    return null;
}

function corrigerPrototype(chemin: NodePath<t.Node>, code: string, ligne: number): Modification[] | null {
    const noeud = chemin.node;
    if (!couvre(noeud, ligne)) { return null; }

    if (t.isAssignmentExpression(noeud) && t.isMemberExpression(noeud.left, { computed: true })) {
        const cle = extrait(noeud.left.property, code);
        const boucle = chemin.findParent((p) => p.isLoop() || p.isFunction());
        const action = boucle?.isLoop() ? 'continue;' : `throw new Error('Clé interdite');`;
        const garde = insererAvant(chemin, code, [`if (${CLES_PROTOTYPE}.includes(String(${cle}))) ${action}`]);
        return garde && [garde];
    }
    if (t.isExpressionStatement(noeud) && t.isCallExpression(noeud.expression) && noeud.expression.arguments.length === 2
        && extrait(noeud.expression.callee, code) === 'Object.assign') {
        const [cible, source] = noeud.expression.arguments.map((a) => extrait(a, code));
        const indentation = indentationDe(noeud, code);
        return [remplacer(noeud, [
            `for (const [cle, valeur] of Object.entries(${source} || {})) {`,
            `  if (!${CLES_PROTOTYPE}.includes(cle)) ${cible}[cle] = valeur;`,
            '}'
        ].join(`\n${indentation}`))];
    }
    return null;
}

function corrigerPrompt(chemin: NodePath<t.Node>, code: string, ligne: number): Modification[] | null {
    if (!chemin.isCallExpression() || !couvre(chemin.node, ligne)) { return null; }
    const modifications: Modification[] = [];
    const borner = (n: t.Node): void => {
        if (!/\.slice\(/.test(extrait(n, code))) {
            modifications.push(remplacer(n, `String(${extrait(n, code)} || '').trim().slice(0, 4000)`));
        }
    };
    chemin.traverse({
        ObjectProperty({ node, parent }) {
            const nom = extrait(node.key, code);
            const messageUtilisateur = nom === 'content' && t.isObjectExpression(parent) && parent.properties.some((p) =>
                t.isObjectProperty(p) && extrait(p.key, code) === 'role' && t.isStringLiteral(p.value, { value: 'user' }));
            if (!messageUtilisateur && nom !== 'input' && nom !== 'prompt') { return; }
            if (t.isTemplateLiteral(node.value)) {
                node.value.expressions.forEach(borner);
            } else if (t.isIdentifier(node.value) || t.isMemberExpression(node.value)) {
                if (node.shorthand) { modifications.push({ debut: node.start!, fin: node.start!, texte: `${nom}: ` }); }
                borner(node.value);
            }
        }
    });
    return modifications.length > 0 ? modifications : null;
}

function corrigerRedirection(chemin: NodePath<t.Node>, code: string, ligne: number): Modification[] | null {
    const noeud = chemin.node;
    if (!couvre(noeud, ligne)) { return null; }

    let cible: t.Node | null | undefined;
    let enveloppe = (sure: string): string => sure;
    if (t.isCallExpression(noeud)) {
        const nom = extrait(noeud.callee, code);
        if (!/(^|\.)(redirect|permanentRedirect)$|router\.(push|replace)$/.test(nom)) { return null; }
        cible = noeud.arguments.find((a) => !t.isNumericLiteral(a));
        if (t.isNewExpression(cible)) {
            cible = cible.arguments[0];
        } else if (nom === 'NextResponse.redirect') {
            const requete = ['request', 'req'].find((n) => chemin.scope.hasBinding(n));
            if (!requete) { return null; }
            enveloppe = (sure) => `new URL(${sure}, ${requete}.url)`; // NextResponse exige une URL absolue
        }
    } else if (t.isAssignmentExpression(noeud) && /^(window\.)?location(\.href)?$/.test(extrait(noeud.left, code))) {
        cible = noeud.right;
    } else if (t.isObjectProperty(noeud) && extrait(noeud.key, code) === 'destination') {
        cible = noeud.value;
    }
    if (!cible || t.isStringLiteral(cible) || t.isObjectExpression(cible)) { return null; }

    const brute = nomLibre(chemin, 'rawTarget');
    const sure = nomLibre(chemin, 'safeTarget');
    const garde = insererAvant(chemin, code, [
        `const ${brute} = String(${extrait(cible, code)} || '/');`,
        `const ${sure} = ${brute}.startsWith('/') && !${brute}.startsWith('//') && !${brute}.includes('\\\\') ? ${brute} : '/';`
    ]);
    return garde && [garde, remplacer(cible, enveloppe(sure))];
}

function corrigerNest(chemin: NodePath<t.Node>, code: string, ligne: number): Modification[] | null {
    const noeud = chemin.node;
    if (!couvre(noeud, ligne)) { return null; }
    const modifications: Modification[] = [];

    if (t.isNewExpression(noeud) && extrait(noeud.callee, code) === 'ValidationPipe') {
        const options = noeud.arguments[0];
        if (!options) { return [{ debut: noeud.callee.end!, fin: noeud.end!, texte: `({ ${VALIDATION_NEST} })` }]; }
        if (!t.isObjectExpression(options) || /whitelist/.test(extrait(options, code))) { return null; }
        return [{ debut: options.start! + 1, fin: options.start! + 1, texte: ` whitelist: true, forbidNonWhitelisted: true${options.properties.length ? ',' : ' '}` }];
    }
    if (t.isDecorator(noeud) && t.isCallExpression(noeud.expression) && noeud.expression.arguments.length === 0
        && /^(Body|Query)$/.test(extrait(noeud.expression.callee, code))) {
        modifications.push({ debut: noeud.expression.callee.end!, fin: noeud.end!, texte: `(new ValidationPipe({ ${VALIDATION_NEST} }))` });

        const annotation = t.isIdentifier(chemin.parent) && t.isTSTypeAnnotation(chemin.parent.typeAnnotation)
            ? chemin.parent.typeAnnotation.typeAnnotation : null;
        if (t.isTSAnyKeyword(annotation) || t.isTSObjectKeyword(annotation)) {
            modifications.push({
                debut: annotation.end!, fin: annotation.end!,
                texte: ' /* TODO: remplacer par un DTO class-validator, sans quoi rien n\'est validé */'
            });
        }
        const importNest = (chemin.scope.getProgramParent().block as t.Program).body.find((i): i is t.ImportDeclaration =>
            t.isImportDeclaration(i) && i.source.value === '@nestjs/common' && t.isImportSpecifier(i.specifiers.at(-1)));
        if (importNest && !chemin.scope.hasBinding('ValidationPipe')) {
            const fin = importNest.specifiers.at(-1)!.end!;
            modifications.push({ debut: fin, fin, texte: ', ValidationPipe' });
        }
        return modifications;
    }
    return null;
}

function corrigerXss(chemin: NodePath<t.Node>, code: string, ligne: number, option?: OptionCorrection): Modification[] | null {
    const noeud = chemin.node;
    if (!couvre(noeud, ligne)) { return null; }

    if (t.isAssignmentExpression(noeud) && t.isMemberExpression(noeud.left) && /^(inner|outer)HTML$/.test(extrait(noeud.left.property, code))) {
        const contientBalises = decomposer(noeud.right).some((m) => typeof m === 'string' && m.includes('<'));
        if (option === 'dompurify') {
            const clean = nomLibre(chemin, 'clean');
            const garde = insererAvant(chemin, code, [`const ${clean} = DOMPurify.sanitize(${extrait(noeud.right, code)});`]);
            return garde && [...declarerDOMPurify(chemin, code), garde, remplacer(noeud.right, clean)];
        }
        // textContent afficherait les balises écrites par le développeur : échapper alors les seules données
        if (option === 'escape-html' || contientBalises || noeud.operator !== '=') {
            return echapperHtml(chemin, noeud.right, code);
        }
        return [remplacer(noeud.left.property, 'textContent')];
    }

    if (t.isObjectProperty(noeud) && extrait(noeud.key, code) === '__html' && !t.isStringLiteral(noeud.value)) {
        return [...declarerDOMPurify(chemin, code), remplacer(noeud.value, `DOMPurify.sanitize(${extrait(noeud.value, code)})`)];
    }

    if (!t.isCallExpression(noeud)) { return null; }
    const methode = nomMethode(noeud);
    if (methode === 'insertAdjacentHTML' && noeud.arguments.length === 2) {
        if (option === 'dompurify') {
            return [...declarerDOMPurify(chemin, code), remplacer(noeud.arguments[1], `DOMPurify.sanitize(${extrait(noeud.arguments[1], code)})`)];
        }
        return echapperHtml(chemin, noeud.arguments[1], code);
    }
    if (/^(document\.writeln?|(res|response|reply)(\.status\(\d+\))?\.(send|write|end))$/.test(extrait(noeud.callee, code)) && noeud.arguments[0]) {
        return echapperHtml(chemin, noeud.arguments[0], code);
    }
    // XSS stocké : nettoyer les champs de texte avant l'écriture en base
    if (/^(create|insertOne|insertMany|save)$/.test(methode) && t.isObjectExpression(noeud.arguments[0])) {
        const champs = noeud.arguments[0].properties.filter((p): p is t.ObjectProperty =>
            t.isObjectProperty(p) && /^(content|html|body|message|text|comment|description|note|bio)$/i.test(extrait(p.key, code))
            && (t.isIdentifier(p.value) || t.isMemberExpression(p.value)));
        return champs.length > 0
            ? champs.map((p) => remplacer(p, `${extrait(p.key, code)}: require('isomorphic-dompurify').sanitize(String(${extrait(p.value, code)} || ''))`))
            : null;
    }
    return null;
}

function corrigerCrypto(chemin: NodePath<t.Node>, code: string, ligne: number): Modification[] | null {
    const appel = chemin.node;
    if (!t.isCallExpression(appel) || !couvre(appel, ligne)) { return null; }
    const nom = extrait(appel.callee, code);

    if (nom === 'Math.random') {
        const membre = chemin.parentPath;
        const chaine = membre?.parentPath;
        if (membre?.isMemberExpression() && extrait(membre.node.property, code) === 'toString' && chaine?.isCallExpression()) {
            return [remplacer(chaine.node, `require('crypto').randomBytes(32).toString('hex')`)];
        }
        // Même contrat que Math.random() : un nombre dans [0, 1[
        return [remplacer(appel, `(require('crypto').randomInt(2 ** 47) / 2 ** 47)`)];
    }
    if (/(^|\.)createHash$/.test(nom) && t.isStringLiteral(appel.arguments[0]) && /^(md[245]|sha-?1?|ripemd160)$/i.test(appel.arguments[0].value)) {
        // SHA-256 ne protège pas un mot de passe, et passer à argon2/bcrypt touche l'inscription, la connexion et la base
        const fonction = chemin.findParent((p) => p.isFunction() || p.isVariableDeclarator() || p.isObjectProperty() || p.isStatement());
        const contexte = `${extrait(chemin.getStatementParent()?.node ?? appel, code)} ${fonction ? extrait(fonction.node, code) : ''} ${nomFonction(chemin)}`;
        return /passw|pwd|mdp|motdepasse/i.test(contexte) ? null : [remplacer(appel.arguments[0], `'sha256'`)];
    }
    if (/^bcrypt(js)?\.hash(Sync)?$/.test(nom) && t.isNumericLiteral(appel.arguments[1]) && appel.arguments[1].value < 12) {
        return [remplacer(appel.arguments[1], '12')];
    }
    // Changer un chiffrement rend les données déjà chiffrées illisibles : jamais automatique
    return null;
}

function corrigerSecret(chemin: NodePath<t.Node>, code: string, ligne: number, option?: OptionCorrection): Modification[] | null {
    const noeud = chemin.node;
    if (noeud.loc?.start.line !== ligne) { return null; }

    // process.env.X || 'valeur' : la valeur de secours est le secret
    if (t.isLogicalExpression(noeud) && /^process\.env\.\w+$/.test(extrait(noeud.left, code))) {
        return [{ debut: noeud.left.end!, fin: noeud.end!, texte: '' }];
    }
    if (!t.isStringLiteral(noeud) && !(t.isTemplateLiteral(noeud) && noeud.expressions.length === 0)) { return null; }

    const { parent } = chemin;
    const cible = t.isVariableDeclarator(parent) && parent.init === noeud ? parent.id
        : (t.isObjectProperty(parent) || t.isClassProperty(parent)) && parent.value === noeud ? parent.key
        : (t.isAssignmentExpression(parent) || t.isAssignmentPattern(parent)) && parent.right === noeud ? parent.left
        : null;
    const cle = t.isMemberExpression(cible) ? cible.property : cible;
    const nom = t.isIdentifier(cle) ? cle.name : t.isStringLiteral(cle) ? cle.value : '';
    const valeur = extrait(noeud, code).slice(1, -1);
    if (!nom || !(/pass|pwd|mdp|secret|token|key|cred|auth|jwt|salt|private/i.test(nom) || valeur.length >= 16)) { return null; }

    const nomEnv = nom.replace(/([a-z0-9])([A-Z])/g, '$1_$2').replace(/[^A-Za-z0-9]+/g, '_').replace(/^_+|_+$/g, '').toUpperCase();
    if (!/^[A-Z_]/.test(nomEnv)) { return null; }
    if (option === 'secret-manager') {
        return [remplacer(noeud, `await secretManager.getSecret('${nomEnv.toLowerCase()}')`)];
    }

    const modifications = [remplacer(noeud, `process.env.${nomEnv}`)];
    const declaration = chemin.parentPath?.parentPath;
    if (t.isIdentifier(cible) && t.isVariableDeclarator(parent) && declaration?.isVariableDeclaration()) {
        const instruction = declaration.parentPath.isExportNamedDeclaration() ? declaration.parentPath : declaration;
        if (instruction.parentPath?.isProgram() || instruction.parentPath?.isBlockStatement()) {
            const saut = `\n${indentationDe(instruction.node, code)}`;
            const fin = instruction.node.end!;
            modifications.push({
                debut: fin, fin,
                texte: [`${code[fin - 1] === ';' ? '' : ';'}`, `if (!${nom}) {`, `  throw new Error("${nomEnv} n'est pas définie dans l'environnement");`, '}'].join(saut)
            });
        }
    }
    return modifications;
}

// ---------------------------------------------------------------------------
// Outils
// ---------------------------------------------------------------------------

const extrait = (noeud: t.Node, code: string): string => code.slice(noeud.start!, noeud.end!);
const remplacer = (noeud: t.Node, texte: string): Modification => ({ debut: noeud.start!, fin: noeud.end!, texte });
const couvre = (noeud: t.Node, ligne: number): boolean => !!noeud.loc && noeud.loc.start.line <= ligne && ligne <= noeud.loc.end.line;

function nomMethode(appel: t.CallExpression): string {
    const cible = t.isMemberExpression(appel.callee) ? appel.callee.property : appel.callee;
    return t.isIdentifier(cible) ? cible.name : '';
}

function lectureRequete(noeud: t.Node): boolean {
    let courant = noeud;
    while (t.isMemberExpression(courant)) { courant = courant.object; }
    return t.isMemberExpression(noeud) && t.isIdentifier(courant) && /^(req|request|ctx|event)$/.test(courant.name);
}

function indentationDe(noeud: t.Node, code: string): string {
    return code.slice(code.lastIndexOf('\n', noeud.start! - 1) + 1, noeud.start!).match(/^\s*/)![0];
}

function ligneEntiere(noeud: t.Node, code: string): { debut: number; fin: number } {
    const finLigne = code.indexOf('\n', noeud.end!);
    return { debut: noeud.start! - indentationDe(noeud, code).length, fin: finLigne < 0 ? code.length : finLigne + 1 };
}

function nomLibre(chemin: NodePath<t.Node>, base: string): string {
    let nom = base;
    for (let i = 2; chemin.scope.hasBinding(nom); i++) { nom = `${base}${i}`; }
    return nom;
}

/** Insère des lignes avant l'instruction contenant le nœud ; null si ce n'est pas sans risque */
function insererAvant(chemin: NodePath<t.Node>, code: string, lignes: string[]): Modification | null {
    const instruction = chemin.getStatementParent();
    if (!instruction || instruction.isLoop() || !(instruction.parentPath?.isBlockStatement() || instruction.parentPath?.isProgram())) { return null; }
    // `() => fetch(url)` : l'instruction trouvée est hors de la fonction qui contient le nœud
    if (chemin.getFunctionParent()?.node !== instruction.getFunctionParent()?.node) { return null; }
    const debut = instruction.node.start!;
    const separateur = `\n${indentationDe(instruction.node, code)}`;
    return { debut, fin: debut, texte: lignes.join(separateur) + separateur };
}

/** Nom de la fonction (déclarée ou affectée) qui contient le nœud */
function nomFonction(chemin: NodePath<t.Node>): string {
    const fonction = chemin.getFunctionParent();
    const porteur = fonction?.parent;
    const id = (fonction?.node as t.FunctionDeclaration | undefined)?.id ?? (t.isVariableDeclarator(porteur) ? porteur.id : null);
    return t.isIdentifier(id) ? id.name : '';
}

/** Insère des lignes juste avant l'instruction de premier niveau contenant le nœud */
function insererAuPremierNiveau(chemin: NodePath<t.Node>, texte: string): Modification {
    const racine = chemin.findParent((p) => !!p.parentPath?.isProgram()) ?? chemin;
    return { debut: racine.node.start!, fin: racine.node.start!, texte };
}

function declarerDOMPurify(chemin: NodePath<t.Node>, code: string): Modification[] {
    if (chemin.scope.hasBinding('DOMPurify')) { return []; }
    const declaration = /^\s*(import|export)\s/m.test(code) ? `import DOMPurify from 'dompurify';` : `const DOMPurify = require('dompurify');`;
    return [insererAuPremierNiveau(chemin, `${declaration}\n`)];
}

/** Échappe les seules parties dynamiques d'un contenu HTML */
function echapperHtml(chemin: NodePath<t.Node>, contenu: t.Node, code: string): Modification[] | null {
    const dynamiques = decomposer(contenu).filter((m): m is t.Node =>
        typeof m !== 'string' && !t.isLiteral(m) && !/^escapeHtml\(/.test(extrait(m, code)));
    if (dynamiques.length === 0) { return null; }
    const modifications = dynamiques.map((n) => remplacer(n, `escapeHtml(${extrait(n, code)})`));
    if (!chemin.scope.hasBinding('escapeHtml')) {
        const typage = /:\s*(string|number|any|unknown|void|Request|Response)\b/.test(code) ? ': unknown' : '';
        modifications.unshift(insererAuPremierNiveau(chemin, [
            `function escapeHtml(str${typage}) {`,
            `  return String(str ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')`,
            `    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');`,
            '}', '', ''
        ].join('\n')));
    }
    return modifications;
}

/** Premier argument d'un appel, en remontant à la variable qui le construit si elle ne sert qu'à lui */
function resoudreArgument(chemin: NodePath<t.Node>, ligne: number): { valeur: t.Node; instruction?: t.Node } | null {
    const appel = chemin.node as t.CallExpression;
    const argument = appel.arguments[0];
    if (!argument) { return null; }

    if (t.isIdentifier(argument)) {
        const liaison = chemin.scope.getBinding(argument.name);
        const declaration = liaison?.path.node;
        if (liaison?.constant && liaison.references === 1 && t.isVariableDeclarator(declaration) && t.isIdentifier(declaration.id)
            && declaration.init && decomposer(declaration.init).some((m) => typeof m === 'string')) {
            const instruction = liaison.path.parent as t.VariableDeclaration;
            return couvre(appel, ligne) || couvre(instruction, ligne)
                ? { valeur: declaration.init, instruction: instruction.declarations.length === 1 ? instruction : undefined }
                : null;
        }
    }
    return couvre(appel, ligne) ? { valeur: argument } : null;
}

/** Décompose une concaténation ou un template en textes fixes et expressions */
function decomposer(noeud: t.Node): Array<string | t.Node> {
    if (t.isStringLiteral(noeud)) { return [noeud.value]; }
    if (t.isTemplateLiteral(noeud)) {
        return noeud.quasis.flatMap((q, i) => [q.value.cooked ?? q.value.raw, ...(noeud.expressions[i] ? [noeud.expressions[i]] : [])]);
    }
    if (t.isBinaryExpression(noeud, { operator: '+' }) && !noeud.extra?.parenthesized) {
        const morceaux = [...decomposer(noeud.left), ...decomposer(noeud.right)];
        return morceaux.some((m) => typeof m === 'string') ? morceaux : [noeud]; // addition de nombres
    }
    return [noeud];
}

/** Remplace chaque expression par un repère \0i\0 pour raisonner sur le texte complet */
function marquer(morceaux: Array<string | t.Node>): { texte: string; expressions: t.Node[] } {
    const expressions: t.Node[] = [];
    const texte = morceaux.map((m) => typeof m === 'string' ? m : `\0${expressions.push(m) - 1}\0`).join('');
    return { texte, expressions };
}

/** Reconstruit une expression JS à partir d'un texte contenant des repères */
function reconstruire(texte: string, expressions: t.Node[], code: string, enChaine = false): string {
    const seul = texte.match(/^\0(\d+)\0$/);
    if (seul) {
        const expression = extrait(expressions[Number(seul[1])], code);
        return enChaine ? `String(${expression})` : expression;
    }
    if (!texte.includes('\0')) { return `'${texte.replace(/['\\]/g, '\\$&')}'`; }
    const corps = texte.replace(/[`\\]|\$\{/g, '\\$&').replace(/\0(\d+)\0/g, (_, i) => `\${${extrait(expressions[Number(i)], code)}}`);
    return `\`${corps}\``;
}

/** Transforme une requête SQL construite dynamiquement en requête paramétrée, ou null */
function parametrerSql(
    noeud: t.Node,
    code: string,
    repere: (index: number, parametre: string) => string
): { sql: string; parametres: string[] } | null {
    const { texte, expressions } = marquer(decomposer(noeud));
    if (expressions.length === 0 || !/^\s*(select|insert|update|delete|with|replace)\b/i.test(texte)) { return null; }
    if (/[`\\]/.test(texte)) { return null; }

    const parametres: string[] = [];
    let applicable = true;
    const sql = texte.replace(/'[^']*'|\0\d+\0/g, (morceau, position: number) => {
        if (!morceau.includes('\0')) { return morceau; }
        // Un nom de table ou de colonne ne peut pas être un paramètre
        const avant = texte.slice(0, position);
        const clause = avant.match(/\b(select|from|join|into|update|table|by|set|where|and|or|on|values|having|limit|offset|in|like|between)\b/gi)?.pop()?.toLowerCase();
        const position_valeur = /(=|<|>|\b(i?like|in|and|between|limit|offset)|[(,])\s*$/i.test(avant);
        if (!position_valeur || /^(select|from|join|into|update|table|by)$/.test(clause ?? '')) { applicable = false; }

        const parametre = reconstruire(morceau.replace(/^'(.*)'$/s, '$1'), expressions, code);
        parametres.push(parametre);
        return repere(parametres.length - 1, parametre);
    });
    return applicable && !sql.includes('\0') ? { sql, parametres } : null;
}
