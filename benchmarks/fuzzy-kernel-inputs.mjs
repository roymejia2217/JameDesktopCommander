import { writeFileSync } from 'node:fs';
import assert from 'node:assert/strict';
const output = process.argv[2];
assert.ok(output);
const exact = 'const report_entry = "Desktop Commander handles important file operations with care";';
const near = exact.replace('Commander', 'Comander');
const filler = 'const other_example = "Desktop Commander handles unrelated file operations with care";';
const cases = [
    ['', ''], ['', 'abc'], ['abc', ''], ['abc', 'abc'], ['abc', 'xbc'],
    ['😀X', '😀'], ['a😀b', 'a😃b'], ['é café Ελληνικά 中文', 'é café Ελληνικά 中文'],
    ['\uD800', 'x'], ['x', '\uDC00'], ['\u0000', '\u0000'],
    ['header\r\n' + exact + '\r\nfooter', near],
    ['😀header\n' + exact + '\nfooter', near],
    [exact + '\n' + exact, near],
    [exact.replace('important', 'unrelated') + '\n' + exact, near],
    [Array(1024).fill(filler).concat(exact).join('\n'), near],
    [Array(1025).fill(filler).concat(exact).join('\n'), near],
    [Array(14000).fill(filler).join('\n'), near],
    ['abcdef\nxyz123', 'abcdeX\nxyz123'],
    ['z'.repeat(4096), 'x'.repeat(257)],
    ['x'.repeat(50), 'x'.repeat(256)],
];
const encode = value => value.isWellFormed() ? value
    : { $utf16: Array.from({ length: value.length }, (_, i) => value.charCodeAt(i)) };
writeFileSync(output, cases.map(args => JSON.stringify({ fn: 'fuzzyKernel', args: args.map(encode) })).join('\n') + '\n', 'utf8');
