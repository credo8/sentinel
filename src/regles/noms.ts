import * as t from '@babel/types';

/** `a.b.c` ou `a['b'].c` → « a.b.c » ; un appel au milieu de la chaîne est ignoré */
export function obtenirNomComplet(noeud: t.Node): string {
    const parties: string[] = [];
    let courant = noeud;
    while (t.isMemberExpression(courant)) {
        if (t.isIdentifier(courant.property)) { parties.unshift(courant.property.name); }
        else if (t.isStringLiteral(courant.property)) { parties.unshift(courant.property.value); }
        courant = courant.object;
    }
    if (t.isIdentifier(courant)) { parties.unshift(courant.name); }
    return parties.join('.');
}

/** `a.b()` ou `b()` → « b » */
export function obtenirNomMethode(callee: t.Node): string {
    if (t.isIdentifier(callee)) { return callee.name; }
    return t.isMemberExpression(callee) && t.isIdentifier(callee.property) ? callee.property.name : '';
}
