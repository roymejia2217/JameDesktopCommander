import test from 'node:test';
import assert from 'node:assert/strict';
import { runFuzzySearch } from '../dist/tools/fuzzySearchCore.js';
import { tryRustFuzzySearch } from '../dist/tools/fuzzySearchWasm.js';
const stable = ({result,metrics}) => ({result,iterative:metrics.iterative && {...metrics.iterative,execution_time_ms:0}});

test('held-out deterministic UTF-16 differential corpus on the integrated engine', () => {
    let state = 0x4102026;
    const rand = max => {
        state = (Math.imul(state,1664525)+1013904223)>>>0;
        return state % max;
    };
    const alphabet = ['a','b','c','\u00e9','\u00df','\u{1f600}','\u{1f603}','\u4e2d','\r','\n','\0','\uD800','\uDC00'];
    const string = n => Array.from({length:n},()=>alphabet[rand(alphabet.length)]).join('');
    let accelerated=0, fallback=0;
    for(let i=0;i<3000;i++) {
        let text=string(rand(180));
        let query=i%2===0?string(rand(60)):text.slice(rand(text.length+1),rand(text.length+1));
        if(i%5!==0){text=text.toWellFormed();query=query.toWellFormed();}
        const actual=tryRustFuzzySearch(text,query);
        if(text.isWellFormed()&&query.isWellFormed()){assert.ok(actual);accelerated++;}
        else {assert.equal(actual,null);fallback++;}
        assert.deepEqual(stable(runFuzzySearch(text,query,()=>actual)),stable(runFuzzySearch(text,query)),`case ${i}`);
    }
    assert.ok(accelerated>=2400 && fallback>0);
    console.log(JSON.stringify({accelerated,fallback,total:accelerated+fallback}));
});
