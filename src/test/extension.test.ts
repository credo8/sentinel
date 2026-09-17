import * as assert from 'assert';
import * as myExtension from '../extension';

suite('Sentinel — Suite de tests', () => {

    test('activate et deactivate sont des fonctions exportees', () => {
        assert.strictEqual(typeof myExtension.activate, 'function', 'activate doit etre une fonction');
        assert.strictEqual(typeof myExtension.deactivate, 'function', 'deactivate doit etre une fonction');
    });

    test('deactivate peut etre appelee sans erreur avant activate', () => {
        assert.doesNotThrow(() => {
            myExtension.deactivate();
        });
    });

});
