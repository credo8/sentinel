import * as t from '@babel/types';
import {
    ContexteAnalyse,
    Correction,
    creerVulnerabilite,
    MetadonneesOWASP,
    RessourceApprentissage,
    RegleSecurite,
    Severite,
    Vulnerabilite
} from '../types/Vulnerabilite';
import { NoeudAvecContexte } from '../analyseur/ParseurAST';

// ---------------------------------------------------------------------------
// Types internes
// ---------------------------------------------------------------------------

/**
 * Sous-types de vulnérabilités de validation NestJS détectés
 */
type TypeNestValidation =
    | 'body_type_any'
    | 'body_type_object'
    | 'query_type_any'
    | 'param_type_any'
    | 'dto_sans_decorateur'
    | 'validation_pipe_sans_whitelist'
    | 'nested_dto_sans_validate_nested'
    | 'dto_champ_requis_sans_is_not_empty'
    | 'dto_enum_sans_is_enum'
    | 'mass_assignment_sans_whitelist'
    | 'global_pipe_absent';

interface InfoDecorateur {
    nom: string;
    typeDetecte: TypeNestValidation;
    severite: Severite;
    cvss: number;
    description: string;
}

// ---------------------------------------------------------------------------
// Règle principale
// ---------------------------------------------------------------------------

/**
 * Règle de détection des validations manquantes dans les applications NestJS.
 *
 * NestJS offre un système de validation puissant via ValidationPipe et
 * class-validator. L'absence de ces mécanismes expose l'application à
 * des attaques par injection de données, mass assignment, type confusion
 * et contournement des règles métier.
 *
 * OWASP A03:2021 — Injection | CWE-20 — Improper Input Validation
 */
export class RegleNestValidationManquante implements RegleSecurite {
    // Identifiants
    id = 'nest-validation-manquante';
    nom = 'Validation NestJS Manquante';
    description =
        'Détecte l\'absence ou la mauvaise configuration de la validation dans les contrôleurs ' +
        'NestJS : @Body() sans DTO typé, ValidationPipe sans whitelist, DTOs sans décorateurs ' +
        'class-validator, et l\'absence de pipe global de validation.';

    // Classification
    categorie = 'ValidationEntree';
    severiteParDefaut: Severite = 'HAUTE';
    tags = [
        'nestjs',
        'validation',
        'dto',
        'class-validator',
        'validation-pipe',
        'mass-assignment',
        'owasp-a03',
        'cwe-20',
        'type-confusion'
    ];

    // Configuration
    active = true;
    priorite = 82;

    // Métadonnées OWASP/CWE
    idOWASP = 'A03:2021';
    idCWE = 'CWE-20';
    references = [
        'https://owasp.org/Top10/A03_2021-Injection/',
        'https://docs.nestjs.com/techniques/validation',
        'https://docs.nestjs.com/pipes#class-validator',
        'https://github.com/typestack/class-validator',
        'https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html',
        'https://cwe.mitre.org/data/definitions/20.html'
    ];

    // -----------------------------------------------------------------------
    // Tables de référence internes
    // -----------------------------------------------------------------------

    /**
     * Décorateurs NestJS de paramètres dont le type est dangereux
     */
    private readonly decorateursParametresDangereux: InfoDecorateur[] = [
        {
            nom: 'Body',
            typeDetecte: 'body_type_any',
            severite: 'HAUTE',
            cvss: 7.5,
            description: '@Body() typé any — accepte n\'importe quelle structure sans validation'
        },
        {
            nom: 'Query',
            typeDetecte: 'query_type_any',
            severite: 'MOYENNE',
            cvss: 6.0,
            description: '@Query() typé any — paramètres de requête sans validation'
        },
        {
            nom: 'Param',
            typeDetecte: 'param_type_any',
            severite: 'MOYENNE',
            cvss: 5.5,
            description: '@Param() typé any — paramètres de route sans validation'
        }
    ];

    /** Décorateurs class-validator couramment requis dans les DTOs */
    private readonly decorateursClassValidator = [
        'IsString', 'IsInt', 'IsNumber', 'IsBoolean', 'IsEmail',
        'IsUrl', 'IsUUID', 'IsDate', 'IsDateString',
        'IsEnum', 'IsArray', 'IsObject',
        'IsNotEmpty', 'IsOptional', 'IsEmpty',
        'MinLength', 'MaxLength', 'Min', 'Max',
        'Matches', 'IsIn', 'IsNotIn',
        'ValidateNested', 'ValidateIf',
        'IsPositive', 'IsNegative', 'IsPort',
        'IsIP', 'IsMACAddress', 'IsHexColor',
        'IsJWT', 'IsBase64', 'IsCreditCard',
        'IsPhoneNumber', 'IsISO8601',
        'ArrayMinSize', 'ArrayMaxSize', 'ArrayUnique'
    ];

    /** Décorateurs NestJS de contrôleur (pour détecter les classes contrôleurs) */
    private readonly decorateursControleur = [
        'Controller', 'Get', 'Post', 'Put', 'Patch', 'Delete',
        'Head', 'Options', 'All', 'HttpCode', 'Header', 'Redirect'
    ];

    /** Noms de types considérés comme non typés / dangereux */
    private readonly typesDangereux = ['any', 'object', 'Object', 'Record', 'unknown'];

    /** Noms de paramètres suggérant une interface plutôt qu'un DTO classe */
    private readonly patternsInterfaceNonDTO = [
        /interface$/i,
        /^I[A-Z]/,   // Convention iXxx pour interfaces TypeScript
        /Data$/,
        /Payload$/,
        /Input$/
    ];

    // -----------------------------------------------------------------------
    // Point d'entrée principal
    // -----------------------------------------------------------------------

    analyser(noeud: any, contexteNoeud: NoeudAvecContexte, contexteAnalyse: ContexteAnalyse): Vulnerabilite[] {
        const vulnerabilites: Vulnerabilite[] = [];

        // 1. Détecter les méthodes de contrôleur avec @Body()/@Query()/@Param() non typés
        if (t.isClassMethod(noeud) || t.isClassDeclaration(noeud)) {
            const vulnsParams = this.analyserParametresMethode(noeud, contexteNoeud, contexteAnalyse);
            vulnerabilites.push(...vulnsParams);
        }

        // 2. Détecter new ValidationPipe() sans whitelist: true
        if (t.isCallExpression(noeud) || t.isNewExpression(noeud)) {
            const vulnPipe = this.analyserValidationPipe(noeud, contexteNoeud, contexteAnalyse);
            if (vulnPipe) {
                vulnerabilites.push(vulnPipe);
            }
        }

        // 3. Détecter les classes DTO sans décorateurs class-validator
        if (t.isClassDeclaration(noeud)) {
            const vulnDTO = this.analyserClasseDTO(noeud, contexteNoeud, contexteAnalyse);
            if (vulnDTO) {
                vulnerabilites.push(vulnDTO);
            }
        }

        // 4. Détecter Object.assign(entity, dto) sans whitelist Prisma/TypeORM
        if (t.isCallExpression(noeud)) {
            const vulnMassAssign = this.analyserMassAssignment(noeud, contexteNoeud, contexteAnalyse);
            if (vulnMassAssign) {
                vulnerabilites.push(vulnMassAssign);
            }
        }

        // 5. Détection Express : total financier venant de req.body sans recalcul serveur
        if (t.isObjectProperty(noeud) || t.isVariableDeclarator(noeud)) {
            const vulnTotal = this.analyserTotalClientNonVerifie(noeud, contexteNoeud, contexteAnalyse);
            if (vulnTotal) { vulnerabilites.push(vulnTotal); }
        }

        return vulnerabilites;
    }

    // -----------------------------------------------------------------------
    // Analyseurs spécialisés
    // -----------------------------------------------------------------------

    /**
     * Détecte les paramètres de méthodes de contrôleur avec des types dangereux :
     * @Body() body: any, @Query() query: object, @Param() params: any
     */
    private analyserParametresMethode(
        noeud: t.ClassMethod | t.ClassDeclaration,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): Vulnerabilite[] {
        const vulnerabilites: Vulnerabilite[] = [];

        // Ne traiter que les méthodes de classe
        if (!t.isClassMethod(noeud)) {
            return vulnerabilites;
        }

        const methode = noeud as t.ClassMethod;

        // Vérifier que la méthode appartient à un contrôleur NestJS
        if (!this.estDansControleurNestJS(contexteNoeud, contexteAnalyse)) {
            return vulnerabilites;
        }

        for (const param of methode.params) {
            const infoVuln = this.analyserParametre(param, contexteNoeud, contexteAnalyse);
            if (infoVuln) {
                vulnerabilites.push(infoVuln);
            }
        }

        return vulnerabilites;
    }

    /**
     * Analyse un paramètre individuel d'une méthode de contrôleur
     */
    private analyserParametre(
        param: t.Node,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): Vulnerabilite | null {
        // Les paramètres décorés dans TypeScript sont des TSParameterProperty
        // ou des Identifier avec décorations
        let decorateurs: any[] = [];
        let typeAnnotation: t.TSTypeAnnotation | null = null;
        let nomParam = '';

        if (t.isIdentifier(param)) {
            decorateurs = (param as any).decorators ?? [];
            typeAnnotation = (param as any).typeAnnotation ?? null;
            nomParam = param.name;
        } else if (t.isAssignmentPattern(param)) {
            const left = param.left;
            if (t.isIdentifier(left)) {
                decorateurs = (left as any).decorators ?? [];
                typeAnnotation = (left as any).typeAnnotation ?? null;
                nomParam = left.name;
            }
        }

        if (decorateurs.length === 0) {
            return null;
        }

        // Chercher un décorateur NestJS de paramètre (@Body, @Query, @Param)
        let decorateurTrouve: InfoDecorateur | null = null;
        for (const dec of decorateurs) {
            const nomDec = this.obtenirNomDecorateur(dec);
            const info = this.decorateursParametresDangereux.find(d => d.nom === nomDec);
            if (info) {
                decorateurTrouve = info;
                break;
            }
        }

        if (!decorateurTrouve) {
            return null;
        }

        // Vérifier si le type est dangereux
        if (!typeAnnotation) {
            // Pas d'annotation de type du tout — encore plus dangereux que 'any'
            return this.creerVulnerabiliteInterne(
                param, decorateurTrouve.typeDetecte, contexteNoeud, contexteAnalyse,
                `@${decorateurTrouve.nom}() sans annotation de type pour '${nomParam}' — ` +
                'aucune validation de structure, le contrôleur accepte n\'importe quelle entrée',
                decorateurTrouve.severite, decorateurTrouve.cvss
            );
        }

        const nomType = this.obtenirNomType(typeAnnotation.typeAnnotation);

        if (this.typesDangereux.includes(nomType)) {
            const typeVuln: TypeNestValidation = nomType === 'object' || nomType === 'Object'
                ? 'body_type_object'
                : decorateurTrouve.typeDetecte;

            return this.creerVulnerabiliteInterne(
                param, typeVuln, contexteNoeud, contexteAnalyse,
                `@${decorateurTrouve.nom}() ${nomParam}: ${nomType} — ` +
                `le type '${nomType}' désactive toute validation de structure. ` +
                'Créer un DTO avec class-validator et utiliser ValidationPipe.',
                decorateurTrouve.severite, decorateurTrouve.cvss
            );
        }

        // Vérifier si le type est une interface plutôt qu'une classe DTO
        if (this.patternsInterfaceNonDTO.some(p => p.test(nomType))) {
            return this.creerVulnerabiliteInterne(
                param, decorateurTrouve.typeDetecte, contexteNoeud, contexteAnalyse,
                `@${decorateurTrouve.nom}() ${nomParam}: ${nomType} — ` +
                'les interfaces TypeScript n\'existent pas à l\'exécution et ne peuvent pas ' +
                'être validées par ValidationPipe. Utiliser une classe DTO décorée.',
                'MOYENNE', 6.0
            );
        }

        return null;
    }

    /**
     * Détecte new ValidationPipe() sans les options de sécurité recommandées :
     * whitelist: true, forbidNonWhitelisted: true, transform: true
     */
    private analyserValidationPipe(
        noeud: t.CallExpression | t.NewExpression,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): Vulnerabilite | null {
        const isNew = t.isNewExpression(noeud);
        const callee = isNew ? (noeud as t.NewExpression).callee : (noeud as t.CallExpression).callee;
        const args = isNew ? (noeud as t.NewExpression).arguments : (noeud as t.CallExpression).arguments;

        const nomMethode = t.isIdentifier(callee) ? callee.name : this.obtenirNomMethode(callee);

        if (nomMethode !== 'ValidationPipe') {
            return null;
        }

        // Sans arguments — configuration par défaut non sécurisée
        if (!args || args.length === 0) {
            return this.creerVulnerabiliteInterne(
                noeud, 'validation_pipe_sans_whitelist', contexteNoeud, contexteAnalyse,
                'new ValidationPipe() sans options de sécurité — sans whitelist: true, les ' +
                'propriétés non déclarées dans le DTO sont acceptées silencieusement, ' +
                'ouvrant la voie au mass assignment',
                'HAUTE', 7.2
            );
        }

        const premierArg = args[0];
        if (!t.isObjectExpression(premierArg)) {
            return null;
        }

        // Analyser les options présentes
        const options = this.extraireOptions(premierArg);
        const problemes: string[] = [];

        if (!options.has('whitelist') || options.get('whitelist') === false) {
            problemes.push('whitelist: true manquant (propriétés non déclarées acceptées)');
        }

        if (!options.has('forbidNonWhitelisted') || options.get('forbidNonWhitelisted') === false) {
            problemes.push('forbidNonWhitelisted: true manquant (propriétés inconnues non rejetées)');
        }

        if (problemes.length === 0) {
            return null; // Configuration correcte
        }

        return this.creerVulnerabiliteInterne(
            noeud, 'validation_pipe_sans_whitelist', contexteNoeud, contexteAnalyse,
            `ValidationPipe mal configurée — ${problemes.join('; ')}`,
            'HAUTE', 7.2
        );
    }

    /**
     * Détecte les classes DTO sans décorateurs class-validator sur leurs propriétés.
     * Heuristique : classe avec propriétés TypeScript dont le nom contient "Dto",
     * "DTO", "Body", "Request" mais sans aucun décorateur class-validator.
     */
    private analyserClasseDTO(
        noeud: t.ClassDeclaration,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): Vulnerabilite | null {
        const nomClasse = noeud.id?.name ?? '';

        // Heuristique : identifier les classes DTO par leur nom
        const patternsNomDTO = [/Dto$/i, /DTO$/i, /Body$/i, /Request$/i, /Payload$/i, /Input$/i, /Form$/i];
        const estDTO = patternsNomDTO.some(p => p.test(nomClasse));

        if (!estDTO) {
            return null;
        }

        // Compter les propriétés et les décorateurs class-validator
        let nbProprietes = 0;
        let nbDecorateursCv = 0;
        let aValidateNested = false;
        let aTypeDecorateur = false;
        const proprietesSansDecorateur: string[] = [];

        for (const membre of noeud.body.body) {
            if (!t.isClassProperty(membre) && !t.isClassAccessorProperty(membre)) {
                continue;
            }

            const prop = membre as t.ClassProperty;
            const nomProp = t.isIdentifier(prop.key) ? prop.key.name : '';
            nbProprietes++;

            const decorateurs = (prop as any).decorators ?? [];
            let propADecorateur = false;

            for (const dec of decorateurs) {
                const nomDec = this.obtenirNomDecorateur(dec);
                if (this.decorateursClassValidator.includes(nomDec)) {
                    nbDecorateursCv++;
                    propADecorateur = true;
                }
                if (nomDec === 'ValidateNested') {
                    aValidateNested = true;
                }
                if (nomDec === 'Type') {
                    aTypeDecorateur = true;
                }
            }

            if (!propADecorateur && nomProp) {
                proprietesSansDecorateur.push(nomProp);
            }
        }

        // Pas de propriétés — DTO vide, pas de signalement
        if (nbProprietes === 0) {
            return null;
        }

        // DTO sans aucun décorateur class-validator
        if (nbDecorateursCv === 0) {
            return this.creerVulnerabiliteInterne(
                noeud, 'dto_sans_decorateur', contexteNoeud, contexteAnalyse,
                `Classe DTO '${nomClasse}' sans décorateurs class-validator — ` +
                'ValidationPipe ne peut pas valider la structure si les propriétés ne sont ' +
                'pas décorées. Les ${nbProprietes} propriétés acceptent n\'importe quelle valeur.',
                'HAUTE', 7.0
            );
        }

        // Propriétés sans décorateur dans un DTO partiellement décoré
        if (proprietesSansDecorateur.length > 0 && proprietesSansDecorateur.length >= nbProprietes / 2) {
            return this.creerVulnerabiliteInterne(
                noeud, 'dto_sans_decorateur', contexteNoeud, contexteAnalyse,
                `DTO '${nomClasse}' — ${proprietesSansDecorateur.length} propriété(s) sans décorateur ` +
                `class-validator : [${proprietesSansDecorateur.slice(0, 5).join(', ')}${proprietesSansDecorateur.length > 5 ? '...' : ''}]. ` +
                'Ces propriétés acceptent n\'importe quelle valeur sans validation.',
                'MOYENNE', 5.5
            );
        }

        // ValidateNested sans @Type(() => NestedDto)
        if (aValidateNested && !aTypeDecorateur) {
            return this.creerVulnerabiliteInterne(
                noeud, 'nested_dto_sans_validate_nested', contexteNoeud, contexteAnalyse,
                `DTO '${nomClasse}' utilise @ValidateNested() sans @Type(() => NestedDto) — ` +
                'class-transformer ne peut pas instancier la classe imbriquée sans @Type(), ' +
                'la validation des objets imbriqués est donc silencieusement ignorée',
                'HAUTE', 7.0
            );
        }

        return null;
    }

    /**
     * Détecte Object.assign(entity, dto) sans protection whitelist —
     * pattern classique de mass assignment si le dto n'est pas filtré.
     */
    private analyserMassAssignment(
        appel: t.CallExpression,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): Vulnerabilite | null {
        const nomMethode = this.obtenirNomMethode(appel.callee);
        const nomObjet = this.obtenirNomObjet(appel.callee);

        const estObjectAssign = (nomMethode === 'assign' && nomObjet === 'Object');
        const estSpread = false; // Géré séparément via AssignmentExpression

        if (!estObjectAssign) {
            // Détecter repository.save(dto) ou entity.update(dto) dans un contexte sans validation
            const patternsMethodesSave = ['save', 'update', 'create', 'insert', 'merge'];
            if (!patternsMethodesSave.includes(nomMethode)) {
                return null;
            }
        }

        if (!this.estDansControleurNestJS(contexteNoeud, contexteAnalyse)) {
            return null;
        }

        // Vérifier si le deuxième argument (la source) semble être une entrée non filtrée
        const args = appel.arguments;
        if (args.length < 2 && !estObjectAssign) {
            return null;
        }

        const sourceArg = estObjectAssign ? args[1] : args[0];
        if (!sourceArg) {
            return null;
        }

        const nomSource = t.isIdentifier(sourceArg) ? sourceArg.name
            : t.isMemberExpression(sourceArg) ? this.obtenirNomComplet(sourceArg)
            : '';

        // Vérifier si la source ressemble à un paramètre de contrôleur non filtré
        if (this.estParametreNonFiltre(nomSource, contexteNoeud)) {
            return this.creerVulnerabiliteInterne(
                appel, 'mass_assignment_sans_whitelist', contexteNoeud, contexteAnalyse,
                `${nomObjet ? nomObjet + '.' : ''}${nomMethode}(${nomSource}) — ` +
                'potentiel mass assignment : si le DTO n\'a pas de whitelist configurée via ' +
                'ValidationPipe({ whitelist: true }), des propriétés non prévues peuvent être ' +
                'assignées à l\'entité (ex: isAdmin: true, role: "admin")',
                'HAUTE', 7.8
            );
        }

        return null;
    }

    // -----------------------------------------------------------------------
    // Helpers d'analyse
    // -----------------------------------------------------------------------

    /**
     * Vérifie si le contexte est un contrôleur NestJS (classe avec @Controller
     * ou méthode avec @Get, @Post, etc.)
     */
    private estDansControleurNestJS(
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): boolean {
        // Vérifier les parents pour trouver une classe avec décorateur de contrôleur
        for (const parent of contexteNoeud.parents) {
            if (t.isClassDeclaration(parent) || t.isClassExpression(parent)) {
                const decorateurs = (parent as any).decorators ?? [];
                for (const dec of decorateurs) {
                    const nomDec = this.obtenirNomDecorateur(dec);
                    if (this.decorateursControleur.includes(nomDec)) {
                        return true;
                    }
                }
            }
        }

        // Heuristique sur le contenu du fichier
        const contenu = contexteAnalyse.contenu;
        return (
            contenu.includes('@Controller') ||
            contenu.includes('@Get(') ||
            contenu.includes('@Post(') ||
            contenu.includes('@Put(') ||
            contenu.includes('@Delete(') ||
            contenu.includes('@Patch(')
        );
    }

    /**
     * Extrait les options d'un objet de configuration ValidationPipe
     */
    private extraireOptions(objetOptions: t.ObjectExpression): Map<string, any> {
        const options = new Map<string, any>();

        for (const prop of objetOptions.properties) {
            if (!t.isObjectProperty(prop)) {
                continue;
            }
            const cle = t.isIdentifier(prop.key) ? prop.key.name
                : t.isStringLiteral(prop.key) ? prop.key.value
                : '';

            if (t.isBooleanLiteral(prop.value)) {
                options.set(cle, prop.value.value);
            } else if (t.isStringLiteral(prop.value)) {
                options.set(cle, prop.value.value);
            } else {
                options.set(cle, true); // Valeur présente mais complexe
            }
        }

        return options;
    }

    /**
     * Obtient le nom d'un décorateur TypeScript
     */
    private obtenirNomDecorateur(decorateur: any): string {
        if (!decorateur || !decorateur.expression) {
            return '';
        }
        const expr = decorateur.expression;
        if (t.isIdentifier(expr)) {
            return expr.name;
        }
        if (t.isCallExpression(expr) && t.isIdentifier(expr.callee)) {
            return expr.callee.name;
        }
        if (t.isCallExpression(expr) && t.isMemberExpression(expr.callee) && t.isIdentifier(expr.callee.property)) {
            return expr.callee.property.name;
        }
        return '';
    }

    /**
     * Obtient le nom d'un type TypeScript depuis son nœud AST
     */
    private obtenirNomType(typeNoeud: t.TSType | null): string {
        if (!typeNoeud) {
            return '';
        }
        if (t.isTSAnyKeyword(typeNoeud)) {
            return 'any';
        }
        if (t.isTSObjectKeyword(typeNoeud)) {
            return 'object';
        }
        if (t.isTSUnknownKeyword(typeNoeud)) {
            return 'unknown';
        }
        if (t.isTSTypeReference(typeNoeud) && t.isIdentifier(typeNoeud.typeName)) {
            return typeNoeud.typeName.name;
        }
        if (t.isTSStringKeyword(typeNoeud)) {
            return 'string';
        }
        if (t.isTSNumberKeyword(typeNoeud)) {
            return 'number';
        }
        return '';
    }

    /**
     * Vérifie si une variable ressemble à un paramètre de contrôleur non filtré
     */
    private estParametreNonFiltre(nomVariable: string, contexteNoeud: NoeudAvecContexte): boolean {
        const nomMin = nomVariable.toLowerCase();
        const patternsParametresBruts = [
            /^body$/i, /^dto$/i, /^data$/i, /^payload$/i,
            /^input$/i, /^request(body)?$/i, /^params$/i
        ];
        return patternsParametresBruts.some(p => p.test(nomMin));
    }

    // -----------------------------------------------------------------------
    // Helpers AST
    // -----------------------------------------------------------------------

    private obtenirNomMethode(callee: t.Node): string {
        if (t.isIdentifier(callee)) {
            return callee.name;
        }
        if (t.isMemberExpression(callee) && t.isIdentifier(callee.property)) {
            return callee.property.name;
        }
        return '';
    }

    private obtenirNomObjet(callee: t.Node): string {
        if (t.isMemberExpression(callee) && t.isIdentifier(callee.object)) {
            return callee.object.name;
        }
        return '';
    }

    private obtenirNomComplet(noeud: t.Node): string {
        if (t.isIdentifier(noeud)) {
            return noeud.name;
        }
        if (t.isMemberExpression(noeud)) {
            const parties: string[] = [];
            let courant: t.Node = noeud;
            while (t.isMemberExpression(courant)) {
                if (t.isIdentifier(courant.property)) {
                    parties.unshift(courant.property.name);
                }
                courant = courant.object;
            }
            if (t.isIdentifier(courant)) {
                parties.unshift(courant.name);
            }
            return parties.join('.');
        }
        return '';
    }

    // -----------------------------------------------------------------------
    // Création des vulnérabilités
    // -----------------------------------------------------------------------

    private creerVulnerabiliteInterne(
        _noeud: t.Node,
        type: TypeNestValidation,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse,
        message: string,
        severite: Severite,
        cvss: number
    ): Vulnerabilite {
        const metadonneesOWASP: MetadonneesOWASP = {
            idOWASP: 'A03:2021',
            categorieOWASP: 'Injection / Validation des entrées',
            titreOWASP: 'Validation d\'entrée insuffisante dans NestJS',
            descriptionOWASP:
                'L\'absence de validation des entrées permet à un attaquant de passer des données ' +
                'inattendues qui peuvent corrompre l\'état de l\'application, provoquer des erreurs ' +
                'inattendues, ou exploiter des failles de logique métier via le mass assignment.',
            impactPotentiel:
                'Élévation de privilèges via mass assignment (isAdmin: true), corruption de données, ' +
                'contournement de règles métier, injection de types inattendus causant des erreurs ' +
                'de traitement, et potentiellement des injections dans la base de données si ' +
                'les données non validées sont utilisées dans des requêtes ORM.',
            vecteurAttaque:
                'L\'attaquant envoie une requête HTTP avec des champs supplémentaires non prévus ' +
                '(ex: { email: "user@ex.com", isAdmin: true, role: "SUPERADMIN" }). Sans whitelist, ' +
                'ces champs sont acceptés et peuvent être assignés à l\'entité en base de données.',
            contreMesures: [
                'Configurer ValidationPipe globalement avec whitelist: true et forbidNonWhitelisted: true',
                'Créer des classes DTO dédiées avec des décorateurs class-validator sur chaque propriété',
                'Utiliser @IsString(), @IsInt(), @IsEmail() sur les champs appropriés',
                'Utiliser @ValidateNested() avec @Type(() => NestedDto) pour les objets imbriqués',
                'Ne jamais utiliser @Body() body: any ou @Body() body: object',
                'Ajouter app.useGlobalPipes(new ValidationPipe({ whitelist: true, transform: true })) dans main.ts'
            ]
        };

        const ressources: RessourceApprentissage[] = [
            {
                titre: 'NestJS — Validation (Documentation officielle)',
                url: 'https://docs.nestjs.com/techniques/validation',
                type: 'documentation'
            },
            {
                titre: 'NestJS — Pipes et ValidationPipe',
                url: 'https://docs.nestjs.com/pipes#class-validator',
                type: 'documentation'
            },
            {
                titre: 'class-validator — Décorateurs disponibles',
                url: 'https://github.com/typestack/class-validator#validation-decorators',
                type: 'documentation'
            },
            {
                titre: 'OWASP — Input Validation Cheat Sheet',
                url: 'https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html',
                type: 'cheatsheet'
            },
            {
                titre: 'CWE-20 — Improper Input Validation',
                url: 'https://cwe.mitre.org/data/definitions/20.html',
                type: 'documentation'
            }
        ];

        const ligneCode = contexteAnalyse.contenu.split('\n')[contexteNoeud.position.debut.ligne - 1]?.trim() ?? '';

        const vuln = creerVulnerabilite({
            idRegle: this.id,
            nom: `${this.nom} — ${this.libelleLisible(type)}`,
            categorie: this.categorie,
            severite,
            confidence: this.calculerConfiance(type),
            fichier: contexteAnalyse.fichier,
            ligne: contexteNoeud.position.debut.ligne,
            colonne: contexteNoeud.position.debut.colonne,
            message,
            descriptionDetaillee: this.obtenirDescriptionDetaillee(type),
            impactSecurite:
                'Des données non validées peuvent être utilisées pour élever des privilèges via ' +
                'mass assignment, corrompre des données en base, contourner des règles métier, ' +
                'ou provoquer des erreurs de traitement exploitables.',
            scenarioAttaque: this.obtenirScenarioAttaque(type),
            codeVulnerable: ligneCode,
            codeSecurise: this.obtenirExempleSecurise(type),
            metadonneesOWASP,
            ressources,
            complexiteExploitation: 'FAIBLE',
            impactMetier: 'ELEVE',
            cvssScore: cvss
        });

        vuln.correction = this.genererCorrection(vuln, type as any) ?? undefined;
        vuln.correctionsAlternatives = this.genererCorrectionsAlternatives(type);

        return vuln;
    }

    private genererCorrectionsAlternatives(type: TypeNestValidation): Correction[] {
        const alternatives: Correction[] = [];

        // Alternative 1 : ValidationPipe global dans main.ts
        alternatives.push({
            description: 'Configurer ValidationPipe globalement dans main.ts — protège toute l\'application d\'un coup',
            code: [
                `import { NestFactory } from '@nestjs/core';`,
                `import { ValidationPipe } from '@nestjs/common';`,
                `import { AppModule } from './app.module';`,
                ``,
                `async function bootstrap() {`,
                `  const app = await NestFactory.create(AppModule);`,
                ``,
                `  app.useGlobalPipes(new ValidationPipe({`,
                `    whitelist: true,`,
                `    forbidNonWhitelisted: true,`,
                `    transform: true,`,
                `    transformOptions: {`,
                `      enableImplicitConversion: true`,
                `    }`,
                `  }));`,
                ``,
                `  await app.listen(3000);`,
                `}`,
                ``,
                `bootstrap();`,
                ``,
                `@Post('/users')`,
                `async creerUtilisateur(@Body() dto: CreerUtilisateurDto) {`,
                `  return this.usersService.creer(dto);`,
                `}`
            ].join('\n'),
            type: 'remplacement'
        });

        // Alternative 2 : DTO complet avec class-validator
        if (['body_type_any', 'body_type_object', 'dto_sans_decorateur'].includes(type)) {
            alternatives.push({
                description: 'Créer un DTO complet avec class-validator pour chaque endpoint qui reçoit des données',
                code: [
                    `import { IsString, IsEmail, IsInt, Min, Max, IsOptional, IsEnum, Length, Matches } from 'class-validator';`,
                    `import { Type } from 'class-transformer';`,
                    ``,
                    `export class CreerUtilisateurDto {`,
                    `  @IsString()`,
                    `  @Length(2, 50)`,
                    `  @Matches(/^[a-zA-ZÀ-ÿ '-]+$/, { message: 'Nom invalide' })`,
                    `  nom: string;`,
                    ``,
                    `  @IsEmail()`,
                    `  email: string;`,
                    ``,
                    `  @IsString()`,
                    `  @Length(8, 128)`,
                    `  motDePasse: string;`,
                    ``,
                    `  @IsEnum(['user', 'admin', 'moderator'])`,
                    `  role: string;`,
                    ``,
                    `  @IsOptional()`,
                    `  @IsInt()`,
                    `  @Min(0)`,
                    `  @Max(150)`,
                    `  age?: number;`,
                    `}`,
                    ``,
                    `export class RechercheUtilisateurDto {`,
                    `  @IsOptional()`,
                    `  @IsString()`,
                    `  @Length(1, 100)`,
                    `  q?: string;`,
                    ``,
                    `  @IsOptional()`,
                    `  @Type(() => Number)`,
                    `  @IsInt()`,
                    `  @Min(1)`,
                    `  page?: number;`,
                    ``,
                    `  @IsOptional()`,
                    `  @Type(() => Number)`,
                    `  @IsInt()`,
                    `  @Min(1)`,
                    `  @Max(100)`,
                    `  limite?: number;`,
                    `}`,
                    ``,
                    `@Post('/users')`,
                    `async creer(@Body() dto: CreerUtilisateurDto) {`,
                    `  return this.service.creer(dto);`,
                    `}`,
                    ``,
                    `@Get('/users')`,
                    `async rechercher(@Query() filtres: RechercheUtilisateurDto) {`,
                    `  return this.service.rechercher(filtres);`,
                    `}`
                ].join('\n'),
                type: 'remplacement'
            });
        }

        // Alternative 3 : Validation par endpoint avec @UsePipes
        if (['body_type_any', 'body_type_object', 'validation_pipe_sans_whitelist'].includes(type)) {
            alternatives.push({
                description: 'Appliquer ValidationPipe par endpoint avec @UsePipes si la validation globale n\'est pas possible',
                code: [
                    `import { UsePipes, ValidationPipe } from '@nestjs/common';`,
                    ``,
                    `@Controller('orders')`,
                    `export class OrdersController {`,
                    ``,
                    `  @Post()`,
                    `  @UsePipes(new ValidationPipe({`,
                    `    whitelist: true,`,
                    `    forbidNonWhitelisted: true,`,
                    `    transform: true`,
                    `  }))`,
                    `  async creerCommande(@Body() dto: CreerCommandeDto) {`,
                    `    return this.ordersService.creer(dto);`,
                    `  }`,
                    ``,
                    `  @Get(':id')`,
                    `  async obtenir(`,
                    `    @Param('id', ParseIntPipe) id: number`,
                    `  ) {`,
                    `    return this.ordersService.trouver(id);`,
                    `  }`,
                    ``,
                    `  @Delete(':id')`,
                    `  async supprimer(`,
                    `    @Param('id', ParseUUIDPipe) id: string`,
                    `  ) {`,
                    `    return this.ordersService.supprimer(id);`,
                    `  }`,
                    `}`
                ].join('\n'),
                type: 'remplacement'
            });
        }

        // Alternative 4 : DTOs imbriqués pour objets complexes
        if (['nested_dto_sans_validate_nested', 'mass_assignment_sans_whitelist'].includes(type)) {
            alternatives.push({
                description: 'Utiliser @ValidateNested et @Type pour valider les DTOs imbriqués et éviter le mass assignment',
                code: [
                    `import { ValidateNested, IsArray, Type as CTType } from 'class-validator';`,
                    `import { Type } from 'class-transformer';`,
                    `import { PartialType, OmitType, PickType } from '@nestjs/mapped-types';`,
                    ``,
                    `export class AdresseDto {`,
                    `  @IsString() @Length(1, 100) rue: string;`,
                    `  @IsString() @Length(1, 50) ville: string;`,
                    `  @IsString() @Matches(/^[0-9]{5}$/) codePostal: string;`,
                    `}`,
                    ``,
                    `export class ProfilUtilisateurDto {`,
                    `  @IsString() @Length(2, 50) nom: string;`,
                    ``,
                    `  @ValidateNested()`,
                    `  @Type(() => AdresseDto)`,
                    `  adresse: AdresseDto;`,
                    ``,
                    `  @IsArray()`,
                    `  @ValidateNested({ each: true })`,
                    `  @Type(() => AdresseDto)`,
                    `  adressesSecondaires: AdresseDto[];`,
                    `}`,
                    ``,
                    `export class MettreAJourProfilDto extends PickType(ProfilUtilisateurDto, ['nom', 'adresse']) {}`,
                    ``,
                    `export class MettreAJourAdminDto extends OmitType(ProfilUtilisateurDto, ['role', 'permissions']) {}`,
                    ``,
                    `const dto = plainToInstance(MettreAJourProfilDto, req.body);`,
                    `Object.assign(entity, dto);`
                ].join('\n'),
                type: 'remplacement'
            });
        }

        // Alternative 5 : Validation personnalisée avec Zod (si class-validator non souhaité)
        alternatives.push({
            description: 'Alternative avec Zod : créer un ZodValidationPipe si class-validator n\'est pas utilisé dans le projet',
            code: [
                `import { PipeTransform, Injectable, BadRequestException } from '@nestjs/common';`,
                `import { ZodSchema } from 'zod';`,
                ``,
                `@Injectable()`,
                `export class ZodValidationPipe implements PipeTransform {`,
                `  constructor(private schema: ZodSchema) {}`,
                ``,
                `  transform(value: unknown) {`,
                `    const result = this.schema.safeParse(value);`,
                `    if (!result.success) {`,
                `      throw new BadRequestException(result.error.flatten());`,
                `    }`,
                `    return result.data;`,
                `  }`,
                `}`,
                ``,
                `import { z } from 'zod';`,
                ``,
                `const schemaCreerUtilisateur = z.object({`,
                `  nom: z.string().min(2).max(50),`,
                `  email: z.string().email(),`,
                `  role: z.enum(['user', 'admin'])`,
                `});`,
                ``,
                `type CreerUtilisateurDto = z.infer<typeof schemaCreerUtilisateur>;`,
                ``,
                `@Post('/users')`,
                `async creer(`,
                `  @Body(new ZodValidationPipe(schemaCreerUtilisateur)) dto: CreerUtilisateurDto`,
                `) {`,
                `  return this.service.creer(dto);`,
                `}`
            ].join('\n'),
            type: 'remplacement'
        });

        return alternatives;
    }

    private libelleLisible(type: TypeNestValidation): string {
        const libelles: Record<TypeNestValidation, string> = {
            body_type_any: '@Body() typé any',
            body_type_object: '@Body() typé object',
            query_type_any: '@Query() typé any',
            param_type_any: '@Param() typé any',
            dto_sans_decorateur: 'DTO sans décorateurs class-validator',
            validation_pipe_sans_whitelist: 'ValidationPipe sans whitelist',
            nested_dto_sans_validate_nested: 'DTO imbriqué sans @ValidateNested + @Type',
            dto_champ_requis_sans_is_not_empty: 'Champ requis sans @IsNotEmpty()',
            dto_enum_sans_is_enum: 'Champ enum sans @IsEnum()',
            mass_assignment_sans_whitelist: 'Mass assignment sans whitelist',
            global_pipe_absent: 'Pipe global de validation absent'
        };
        return libelles[type] ?? type;
    }

    private calculerConfiance(type: TypeNestValidation): number {
        const confiances: Record<TypeNestValidation, number> = {
            body_type_any: 95,
            body_type_object: 92,
            query_type_any: 88,
            param_type_any: 85,
            dto_sans_decorateur: 90,
            validation_pipe_sans_whitelist: 92,
            nested_dto_sans_validate_nested: 88,
            dto_champ_requis_sans_is_not_empty: 80,
            dto_enum_sans_is_enum: 80,
            mass_assignment_sans_whitelist: 78,
            global_pipe_absent: 75
        };
        return confiances[type] ?? 80;
    }

    private obtenirDescriptionDetaillee(type: TypeNestValidation): string {
        switch (type) {
            case 'body_type_any':
            case 'body_type_object':
                return 'Typer @Body() avec any ou object désactive complètement la validation ' +
                    'NestJS. ValidationPipe ne peut valider que des instances de classes DTO ' +
                    'décorées avec class-validator. Avec any, n\'importe quelle structure JSON ' +
                    'est acceptée, permettant des attaques de mass assignment et l\'injection ' +
                    'de propriétés non prévues dans les entités de base de données.';

            case 'query_type_any':
                return 'Les paramètres de requête (@Query()) typés any acceptent n\'importe quelle ' +
                    'valeur sans validation. Un attaquant peut envoyer des types inattendus ' +
                    '(tableaux au lieu de chaînes, objets au lieu de nombres) qui peuvent causer ' +
                    'des erreurs de traitement, des injections NoSQL ou des comportements inattendus.';

            case 'param_type_any':
                return 'Les paramètres de route (@Param()) typés any acceptent n\'importe quelle ' +
                    'valeur sans validation. Pour les IDs, cela permet de passer des valeurs ' +
                    'non numériques ou des formats SQL/NoSQL malveillants si le paramètre est ' +
                    'utilisé directement dans des requêtes de base de données.';

            case 'dto_sans_decorateur':
                return 'Une classe DTO sans décorateurs class-validator (@IsString(), @IsEmail(), etc.) ' +
                    'n\'est pas validée par ValidationPipe même si le pipe est configuré. ' +
                    'Toutes les propriétés acceptent n\'importe quelle valeur ou type, rendant ' +
                    'la validation complètement inopérante malgré sa présence apparente.';

            case 'validation_pipe_sans_whitelist':
                return 'ValidationPipe sans whitelist: true accepte toutes les propriétés envoyées ' +
                    'par le client, même celles non déclarées dans le DTO. Cela permet des attaques ' +
                    'de mass assignment : un attaquant peut ajouter isAdmin: true, role: "ADMIN", ' +
                    'createdAt: "date passée" dans sa requête et ces propriétés seront propagées ' +
                    'à travers l\'application si elles ne sont pas explicitement filtrées.';

            case 'nested_dto_sans_validate_nested':
                return '@ValidateNested() indique à class-validator de valider un objet imbriqué, ' +
                    'mais sans @Type(() => NestedClass), class-transformer ne sait pas quelle ' +
                    'classe instancier. L\'objet imbriqué est traité comme un objet JavaScript ' +
                    'brut et la validation est silencieusement ignorée, même si @ValidateNested() ' +
                    'est présent.';

            case 'mass_assignment_sans_whitelist':
                return 'L\'assignation directe de données de requête à une entité (Object.assign, ' +
                    'repository.save(dto)) sans filtrage préalable est le pattern classique du ' +
                    'mass assignment. Sans ValidationPipe({ whitelist: true }), des propriétés ' +
                    'non prévues traversent jusqu\'à l\'entité et peuvent modifier des champs ' +
                    'sensibles comme isAdmin, role, password ou updatedAt.';

            default:
                return 'La validation des entrées est insuffisante dans ce contrôleur NestJS. ' +
                    'Des données non validées peuvent être traitées par l\'application, ' +
                    'ouvrant la voie à des comportements inattendus ou des failles de sécurité.';
        }
    }

    private obtenirScenarioAttaque(type: TypeNestValidation): string {
        switch (type) {
            case 'body_type_any':
            case 'body_type_object':
                return 'L\'attaquant envoie POST /users avec le corps : ' +
                    '{ "email": "attaquant@ex.com", "password": "1234", "isAdmin": true, ' +
                    '"role": "SUPERADMIN", "emailVerified": true }. ' +
                    'Sans whitelist, toutes ces propriétés sont acceptées et, si Object.assign() ' +
                    'ou repository.save() est utilisé, l\'attaquant obtient les droits administrateur.';

            case 'query_type_any':
                return 'L\'attaquant envoie GET /products?limit=[$gt]=0 (injection NoSQL) ou ' +
                    '?sort={"$where": "sleep(1000)"} si la valeur est passée directement à une ' +
                    'requête MongoDB. Avec @Query() query: any, aucune validation de type ' +
                    'n\'empêche ces structures d\'atteindre la base de données.';

            case 'dto_sans_decorateur':
                return 'L\'attaquant envoie un email au format invalide, un nombre négatif pour ' +
                    'une quantité, ou une chaîne de 50000 caractères pour un champ nom. ' +
                    'Sans décorateurs @IsEmail(), @IsPositive(), @MaxLength(), ValidationPipe ' +
                    'accepte ces valeurs sans signaler d\'erreur.';

            case 'validation_pipe_sans_whitelist':
                return 'L\'attaquant soumet : { "username": "alice", "password": "secret", ' +
                    '"isAdmin": true, "createdAt": "2020-01-01", "deletedAt": null }. ' +
                    'Sans whitelist: true, ces propriétés supplémentaires traversent jusqu\'au ' +
                    'service et peuvent modifier des champs critiques de l\'entité utilisateur.';

            case 'nested_dto_sans_validate_nested':
                return 'Le DTO principal est correctement validé, mais l\'objet imbriqué ' +
                    '(ex: adresse, permissions) ne l\'est pas car @Type() est absent. ' +
                    'L\'attaquant peut injecter des propriétés arbitraires dans l\'objet imbriqué ' +
                    'qui seront silencieusement acceptées et persistées en base.';

            case 'mass_assignment_sans_whitelist':
                return 'Le contrôleur fait : const user = await this.userService.create(createUserDto). ' +
                    'Le service fait : Object.assign(entity, dto). ' +
                    'L\'attaquant envoie { name: "Alice", isAdmin: true } et obtient les droits admin, ' +
                    'car dto.isAdmin est assigné à entity.isAdmin sans filtre.';

            default:
                return 'Des données non validées atteignent la couche service/repository et ' +
                    'peuvent être utilisées pour manipuler les entités ou les requêtes.';
        }
    }

    private obtenirExempleSecurise(type: TypeNestValidation): string {
        switch (type) {
            case 'body_type_any':
            case 'body_type_object':
                return [
                    "import { IsEmail, IsString, MinLength, IsEnum } from 'class-validator';",
                    '',
                    'export class CreerUtilisateurDto {',
                    '  @IsEmail()',
                    '  email: string;',
                    '',
                    '  @IsString()',
                    '  @MinLength(8)',
                    '  password: string;',
                    '',
                    '  @IsString()',
                    '  @IsNotEmpty()',
                    '  nom: string;',
                    '}',
                    '',
                    '@Post()',
                    'async creerUtilisateur(@Body() dto: CreerUtilisateurDto) {',
                    '  return this.userService.creer(dto);',
                    '}'
                ].join('\n');

            case 'validation_pipe_sans_whitelist':
                return [
                    "import { ValidationPipe } from '@nestjs/common';",
                    '',
                    'async function bootstrap() {',
                    '  const app = await NestFactory.create(AppModule);',
                    '',
                    '  app.useGlobalPipes(new ValidationPipe({',
                    '    whitelist: true,',
                    '    forbidNonWhitelisted: true,',
                    '    transform: true,',
                    '    transformOptions: {',
                    '      enableImplicitConversion: true',
                    '    },',
                    '    errorHttpStatusCode: 422',
                    '  }));',
                    '',
                    '  await app.listen(3000);',
                    '}'
                ].join('\n');

            case 'dto_sans_decorateur':
                return [
                    "import {",
                    "  IsString, IsNotEmpty, IsNumber, IsPositive,",
                    "  IsEnum, MaxLength, IsOptional, IsArray",
                    "} from 'class-validator';",
                    '',
                    'export enum CategorieProduit {',
                    '  ELECTRONIQUE = "ELECTRONIQUE",',
                    '  VETEMENTS = "VETEMENTS",',
                    '  ALIMENTATION = "ALIMENTATION"',
                    '}',
                    '',
                    'export class CreerProduitDto {',
                    '  @IsString()',
                    '  @IsNotEmpty()',
                    '  @MaxLength(100)',
                    '  nom: string;',
                    '',
                    '  @IsNumber({ maxDecimalPlaces: 2 })',
                    '  @IsPositive()',
                    '  prix: number;',
                    '',
                    '  @IsEnum(CategorieProduit)',
                    '  categorie: CategorieProduit;',
                    '',
                    '  @IsOptional()',
                    '  @IsString()',
                    '  @MaxLength(500)',
                    '  description?: string;',
                    '}'
                ].join('\n');

            case 'nested_dto_sans_validate_nested':
                return [
                    "import { ValidateNested, IsString, IsNotEmpty } from 'class-validator';",
                    "import { Type } from 'class-transformer';",
                    '',
                    'export class AdresseDto {',
                    '  @IsString() @IsNotEmpty() rue: string;',
                    '  @IsString() @IsNotEmpty() ville: string;',
                    '  @IsString() @IsNotEmpty() codePostal: string;',
                    '}',
                    '',
                    'export class CommandeDto {',
                    '  @ValidateNested()',
                    '  @Type(() => AdresseDto)',
                    '  adresseLivraison: AdresseDto;',
                    '}'
                ].join('\n');

            case 'mass_assignment_sans_whitelist':
                return [
                    'async creer(dto: CreerUtilisateurDto): Promise<Utilisateur> {',
                    '  const entity = this.repo.create({',
                    '    email: dto.email,',
                    '    nom: dto.nom,',
                    '    isAdmin: false,',
                    '    role: Role.USER',
                    '  });',
                    '  return this.repo.save(entity);',
                    '}',
                    '',
                    "import { plainToClass, Exclude, Expose } from 'class-transformer';",
                    '@Exclude()',
                    'export class Utilisateur {',
                    '  @Expose() id: number;',
                    '  @Expose() email: string;',
                    '  @Expose() nom: string;',
                    '  isAdmin: boolean = false;',
                    '}'
                ].join('\n');

            default:
                return [
                    'app.useGlobalPipes(new ValidationPipe({',
                    '  whitelist: true,',
                    '  forbidNonWhitelisted: true,',
                    '  transform: true',
                    '}));',
                    '',
                    'export class MonDto {',
                    '  @IsString() @IsNotEmpty() champ: string;',
                    '  @IsInt() @IsPositive() nombre: number;',
                    '}',
                    '',
                    '@Post()',
                    'async action(@Body() dto: MonDto) { ... }'
                ].join('\n');
        }
    }

    // -----------------------------------------------------------------------
    // Interface RegleSecurite — genererCorrection
    // -----------------------------------------------------------------------

    genererCorrection(vulnerabilite: Vulnerabilite, proprieteDangereuse?: any): Correction | null {
        const type = (proprieteDangereuse as TypeNestValidation | undefined)
            ?? this.inferrerTypeDepuisMessage(vulnerabilite.message);

        if (type === 'body_type_any' || type === 'body_type_object') {
            return {
                description:
                    'Remplacer @Body() body: any par un DTO typé avec des décorateurs class-validator. ' +
                    'Chaque propriété attendue doit être déclarée et validée explicitement.',
                code: this.obtenirExempleSecurise('body_type_any'),
                type: 'remplacement'
            };
        }

        if (type === 'validation_pipe_sans_whitelist') {
            return {
                description:
                    'Configurer ValidationPipe avec whitelist: true et forbidNonWhitelisted: true ' +
                    'dans main.ts pour bloquer les propriétés non déclarées dans les DTOs.',
                code: this.obtenirExempleSecurise('validation_pipe_sans_whitelist'),
                type: 'remplacement'
            };
        }

        if (type === 'dto_sans_decorateur') {
            return {
                description:
                    'Ajouter des décorateurs class-validator (@IsString(), @IsEmail(), @IsInt(), etc.) ' +
                    'sur chaque propriété du DTO pour activer la validation par ValidationPipe.',
                code: this.obtenirExempleSecurise('dto_sans_decorateur'),
                type: 'insertion'
            };
        }

        if (type === 'nested_dto_sans_validate_nested') {
            return {
                description:
                    'Ajouter @Type(() => NomDuDtoImbriqué) (de class-transformer) avec @ValidateNested() ' +
                    'pour que class-transformer puisse instancier la classe imbriquée et que ' +
                    'class-validator puisse la valider récursivement.',
                code: this.obtenirExempleSecurise('nested_dto_sans_validate_nested'),
                type: 'insertion'
            };
        }

        if (type === 'mass_assignment_sans_whitelist') {
            return {
                description:
                    'Remplacer Object.assign(entity, dto) par une assignation explicite champ par champ. ' +
                    'Ne jamais assigner directement le DTO à une entité sans filtrage.',
                code: this.obtenirExempleSecurise('mass_assignment_sans_whitelist'),
                type: 'remplacement'
            };
        }

        return {
            description:
                'Configurer ValidationPipe globalement avec whitelist: true et créer des DTOs ' +
                'avec des décorateurs class-validator sur chaque propriété.',
            code: this.obtenirExempleSecurise('body_type_any'),
            type: 'remplacement'
        };
    }

    private inferrerTypeDepuisMessage(message: string): TypeNestValidation {
        if (message.includes('@Body') && (message.includes('any') || message.includes('object'))) {
            return message.includes('object') ? 'body_type_object' : 'body_type_any';
        }
        if (message.includes('@Query')) {
            return 'query_type_any';
        }
        if (message.includes('@Param')) {
            return 'param_type_any';
        }
        if (message.includes('ValidationPipe') || message.includes('whitelist')) {
            return 'validation_pipe_sans_whitelist';
        }
        if (message.includes('décorateur') || message.includes('class-validator')) {
            return 'dto_sans_decorateur';
        }
        if (message.includes('ValidateNested') || message.includes('@Type')) {
            return 'nested_dto_sans_validate_nested';
        }
        if (message.includes('mass assignment') || message.includes('Object.assign')) {
            return 'mass_assignment_sans_whitelist';
        }
        return 'body_type_any';
    }

    // -----------------------------------------------------------------------
    // Validation manquante Express — total financier côté client
    // -----------------------------------------------------------------------

    /**
     * Détecte l'utilisation directe de req.body.total (ou total destructuré depuis req.body)
     * dans une opération de balance/débit sans recalcul serveur.
     *
     * Pattern vulnérable (orders.ts) :
     *   const { items, total } = req.body;
     *   prisma.user.update({ data: { balance: { decrement: total } } });
     */
    private analyserTotalClientNonVerifie(
        noeud: t.ObjectProperty | t.VariableDeclarator,
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse
    ): Vulnerabilite | null {
        const champsPrix = new Set(['total', 'price', 'amount', 'montant', 'prix', 'cost', 'fee']);
        const champsBalance = new Set(['balance', 'decrement', 'increment', 'amount', 'solde']);

        // Cas 1 : { decrement: total } où total vient de req.body
        if (t.isObjectProperty(noeud) && t.isIdentifier(noeud.key)) {
            if (!champsBalance.has(noeud.key.name.toLowerCase())) { return null; }
            const valeur = noeud.value;
            if (!t.isIdentifier(valeur)) { return null; }

            // La valeur est-elle une variable provenant de req.body ?
            const decl = contexteNoeud.portee?.get(valeur.name);
            const codeLocal = this.obtenirLignesVoisinesNest(contexteNoeud, contexteAnalyse, 20);

            const totalVientDeBody = decl
                ? (t.isVariableDeclarator(decl) && decl.init
                    ? this.expressionVientDeReqBody(decl.init)
                    : false)
                : /\{\s*[^}]*\btotal\b[^}]*\}\s*=\s*req\.body/.test(codeLocal)
                    || /req\.body\.total/.test(codeLocal);

            if (!totalVientDeBody && !champsPrix.has(valeur.name.toLowerCase())) { return null; }
            if (!totalVientDeBody) { return null; }

            return this.creerVulnerabiliteInterne(noeud, 'mass_assignment_sans_whitelist',
                contexteNoeud, contexteAnalyse,
                `Validation manquante — "${valeur.name}" vient de req.body et est utilisé directement ` +
                `dans une opération financière (balance.decrement) sans recalcul serveur. ` +
                `Un client peut envoyer un total négatif pour augmenter son solde.`,
                'HAUTE', 7.5
            );
        }

        // Cas 2 : const { total } = req.body dans un contexte de route financière
        if (t.isVariableDeclarator(noeud) && t.isObjectPattern(noeud.id) && noeud.init) {
            if (!this.expressionVientDeReqBody(noeud.init)) { return null; }
            const proprietes = noeud.id.properties;
            const extraitTotal = proprietes.some(p =>
                t.isObjectProperty(p) && t.isIdentifier(p.key) && champsPrix.has(p.key.name.toLowerCase())
            );
            if (!extraitTotal) { return null; }

            // Vérifier que le contexte est une route financière (orders, checkout, payment)
            const codeLocal = this.obtenirLignesVoisinesNest(contexteNoeud, contexteAnalyse, 30);
            const estContexteFinancier = /\b(order|commande|checkout|payment|paiement|balance|solde|invoice|facture)\b/i.test(codeLocal);
            if (!estContexteFinancier) { return null; }

            return this.creerVulnerabiliteInterne(noeud, 'mass_assignment_sans_whitelist',
                contexteNoeud, contexteAnalyse,
                `Validation manquante — "total" est extrait de req.body dans une route financière. ` +
                `Le total doit être recalculé côté serveur à partir des prix en base de données, ` +
                `jamais accepté tel quel du client.`,
                'HAUTE', 7.5
            );
        }

        return null;
    }

    private expressionVientDeReqBody(noeud: t.Node): boolean {
        if (t.isMemberExpression(noeud)) {
            if (t.isIdentifier(noeud.object)) {
                return noeud.object.name === 'req' || noeud.object.name === 'request';
            }
        }
        if (t.isIdentifier(noeud)) {
            return noeud.name === 'req' || noeud.name === 'body';
        }
        return false;
    }

    private obtenirLignesVoisinesNest(
        contexteNoeud: NoeudAvecContexte,
        contexteAnalyse: ContexteAnalyse,
        rayon: number
    ): string {
        const lignes = contexteAnalyse.contenu.split('\n');
        const ligne = (contexteNoeud.position?.debut?.ligne ?? 1);
        const debut = Math.max(0, ligne - 1 - rayon);
        const fin = Math.min(lignes.length, ligne + rayon);
        return lignes.slice(debut, fin).join('\n');
    }
}

// ---------------------------------------------------------------------------
// Export
// ---------------------------------------------------------------------------

export const regleNestValidationManquante = new RegleNestValidationManquante();
export default regleNestValidationManquante;
