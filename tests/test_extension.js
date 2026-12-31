/**
 * The extension must leave the file exactly as the engine patched it, and mark
 * the lines that the engine has reported.
 *
 * Runs the real command and the real engine with a stand-in for the `vscode`
 * module, so neither VS Code nor npm packages are needed:
 *
 *     node --test tests/test_extension.js
 */
const assert = require('assert');
const childProcess = require('child_process');
const fs = require('fs');
const Module = require('module');
const os = require('os');
const path = require('path');
const { after, test } = require('node:test');

let editor, messages, onPrompt;
let notebooks = [];
let startEngine = childProcess.spawn;
const commands = {};
const problems = new Map();  // what the Problems panel lists for each document
const running = [];  // what the status bar says that is running
const listeners = { change: [], close: [] };

class Position {
    constructor(line, character) { this.line = line; this.character = character; }
}
class Range {
    constructor(start, end) { this.start = start; this.end = end; }
}
class Diagnostic {
    constructor(range, message, severity) { Object.assign(this, { range, message, severity }); }
}
class WorkspaceEdit {
    constructor() { this.edits = []; }
    insert(uri, position, text) { this.replace(uri, new Range(position, position), text); }
    replace(uri, range, text) { this.edits.push({ range, text }); }
}

class Document {
    constructor(text, cell, languageId = 'python') {
        Object.assign(this, { text, languageId, version: 1, isClosed: false });
        this.uri = { fsPath: file, toString: () => cell === undefined ? file : `vscode-notebook-cell:${file}#${cell}` };
    }
    get lines() { return this.text.split(/\r\n|\r|\n/); }
    get lineCount() { return this.lines.length; }
    offset(position) {
        const ends = /\r\n|\r|\n/g;
        for (let i = 0; i < position.line; i++) ends.exec(this.text);
        return ends.lastIndex + position.character;
    }
    position(offset) {
        const lines = this.text.slice(0, offset).split(/\r\n|\r|\n/);
        return new Position(lines.length - 1, lines[lines.length - 1].length);
    }
    getText(range) {
        return range ? this.text.slice(this.offset(range.start), this.offset(range.end)) : this.text;
    }
    lineAt(line) {
        const text = this.lines[line];
        return { text, range: new Range(new Position(line, 0), new Position(line, text.length)) };
    }
    apply(edits) {
        // All positions refer to the text before the edit.
        const byOffset = edits.map(e => [this.offset(e.range.start), this.offset(e.range.end), e.text]);
        byOffset.sort((a, b) => b[0] - a[0]);
        const contentChanges = byOffset.map(([start, end, text]) => {
            // VS Code can leave out what stays the same, here at the end.
            let same = 0;
            while (same < Math.min(end - start, text.length) && this.text[end - same - 1] === text[text.length - same - 1]) same++;
            const range = new Range(this.position(start), this.position(end - same));
            return { range, text: text.slice(0, text.length - same) };
        });
        let next = this.text.length;
        for (const [start, end, text] of byOffset) {
            assert.ok(end <= next, 'VS Code refuses edits that overlap');
            next = start;
            this.text = this.text.slice(0, start) + text + this.text.slice(end);
        }
        this.version += 1;
        listeners.change.forEach(listener => listener({ document: this, contentChanges }));
    }
    /** Write `text` at `start` ([line, character]), or in place of what is there up to `end`. */
    type(text, start, end = start) {
        this.apply([{ range: new Range(new Position(...start), new Position(...end)), text }]);
    }
    close() {
        this.isClosed = true;
        listeners.close.forEach(listener => listener(this));
    }
}

const say = kind => (message, ...buttons) => {
    messages.push(`${kind}: ${message}`);
    return Promise.resolve(buttons.length ? onPrompt() : undefined);
};
const listen = kind => listener => { listeners[kind].push(listener); };
const vscode = {
    Position, Range, WorkspaceEdit, Diagnostic,
    DiagnosticSeverity: { Error: 0, Warning: 1 },
    ProgressLocation: { Window: 10 },
    Uri: { parse: text => ({ toString: () => text }) },
    commands: { registerCommand: (name, command) => { commands[name] = command; } },
    languages: {
        createDiagnosticCollection: () => ({
            set: (uri, list) => { problems.set(uri.toString(), list); },
            clear: () => problems.clear()
        })
    },
    window: {
        get activeTextEditor() { return editor; },
        showInformationMessage: say('info'), showWarningMessage: say('warning'), showErrorMessage: say('error'),
        withProgress: (options, task) => {
            running.push(options);
            return task().finally(() => running.splice(running.indexOf(options), 1));
        }
    },
    workspace: {
        onDidChangeTextDocument: listen('change'), onDidCloseTextDocument: listen('close'),
        get notebookDocuments() { return notebooks; },
        applyEdit: edit => { editor.document.apply(edit.edits); return Promise.resolve(true); }
    }
};
const load = Module._load;
const standIns = { vscode, child_process: { ...childProcess, spawn: (...args) => startEngine(...args) } };
Module._load = (name, ...rest) => standIns[name] || load(name, ...rest);
const { activate } = require('../extension');
const runEngine = require('../src/execPatchitpy');

// A temporary folder of our own, to see what is left in it.
const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'redlyne-test-'));
// Where the document is: only its name and folder matter.
const project = fs.mkdtempSync(path.join(os.tmpdir(), 'redlyne-project-'));
let file = path.join(project, 'app.py');
const installed = fs.mkdtempSync(path.join(os.tmpdir(), 'redlyne-installed-'));
activate({ extensionPath: installed, subscriptions: [] });
Object.assign(process.env, { TMPDIR: temp, TEMP: temp, TMP: temp });
after(() => [temp, project, installed].forEach(folder => fs.rmSync(folder, { recursive: true })));


/**
 * Select from `start` to `end` ([line, character]) and run the command.
 * `answer` is called when it asks whether to fix the code.
 */
async function run(text, start, end, answer = () => 'Yes') {
    return runOn(new Document(text), start, end, answer);
}

/** Run the command on one of the cells ([text, language]) of a notebook. */
async function runOnCell(cells, index, start, end, answer) {
    const documents = cells.map(([text, language], i) => new Document(text, i, language));
    const other = [new Document('import random\nrandom.seed(1)', 'x')];  // of another notebook
    notebooks = [other, documents].map(all => ({ getCells: () => all.map(document => ({ document })) }));
    try {
        return await runOn(documents[index], start, end, answer);
    } finally {
        notebooks = [];
    }
}

async function runOn(document, start, end, answer = () => 'Yes', errors = []) {
    messages = [];
    onPrompt = () => answer(document);
    await runCommand(document, start, end);
    await new Promise(resolve => setImmediate(resolve));
    assert.deepStrictEqual(messages.filter(m => m.startsWith('error')), errors);
    assert.deepStrictEqual(fs.readdirSync(temp), [], 'the copy of the document must be deleted');
    return document.text;
}

function runCommand(document, start, end) {
    const last = document.lines.length - 1;
    editor = {
        document,
        selection: new Range(new Position(...(start || [0, 0])), new Position(...(end || [last, document.lines[last].length])))
    };
    return commands['redlyne.runAnalysis']();
}

/** What is marked in a document: the line (from 0), the text and the CWE. */
function marks(document) {
    const found = problems.get(document.uri.toString()) || [];
    return found.map(({ range, code }) => [range.start.line, document.getText(range), code.value]);
}


test('strings are left as they are', async () => {
    const code = [
        'import hashlib',
        'usage = "Usage:\\n  tool \\"file\\""',
        'digest = hashlib.sha1(data).hexdigest()  ',
        ''
    ].join('\n');
    assert.strictEqual(await run(code), code.replace('sha1', 'sha512'));
});

test('only the selected lines change, and imports go with the others', async () => {
    const code = [
        '#!/usr/bin/env python3',
        '"""Tokens."""',
        'from __future__ import annotations',
        '',
        'import random',
        '',
        'def token_one():',
        '    return random.randint(1, 6)',
        '',
        'def token_two():',
        '    return random.randint(1, 6)',
        ''
    ];
    const expected = [...code];
    expected[10] = '    return secrets.SystemRandom().randint(1, 6)';
    expected.splice(4, 0, 'import secrets');
    // from the middle of a line to the start of the next one
    assert.strictEqual(await run(code.join('\n'), [10, 11], [11, 0]), expected.join('\n'));
});

test('lines of which only the line break is selected do not change', async () => {
    const code = 'import yaml\na = yaml.load(x)\nb = yaml.load(y)\nc = yaml.load(z)\n';
    const text = await run(code, [1, 16], [3, 0]);
    assert.strictEqual(text, code.replace('load(y)', 'safe_load(y)'));
});

test('a line selected in part is patched as a whole', async () => {
    const code = [
        'import os',
        'def read(name):',
        "    return open('images/' + name).read()",
        ''
    ].join('\n');
    assert.strictEqual(await run(code, [2, 11], [2, 34]), [
        'import os',
        'def read(name):',
        "    _safe_path = os.path.normpath('images/' + name)",
        "    if not (os.path.abspath(_safe_path) + os.sep).startswith(os.path.join(os.path.abspath('images/'), '')):",
        "        raise FileNotFoundError(2, 'No such file or directory', _safe_path)",
        '    return open(_safe_path).read()',
        ''
    ].join('\n'));
});

test('Windows line endings', async () => {
    const code = 'import random\r\n\r\nx = 1\r\ntoken = random.random()\r\n';
    const patched = await run(code, [3, 0], [3, 5]);
    // (VS Code itself converts the inserted text)
    assert.strictEqual(
        patched.replace(/\r\n/g, '\n'),
        'import secrets\nimport random\n\nx = 1\ntoken = secrets.SystemRandom().random()\n'
    );
});

test('nothing is written if the file changes or is closed while the prompt is open', async () => {
    const code = 'import random\ntoken = random.random()\n';
    const text = await run(code, null, null, document => {
        document.type('import sys\n', [1, 0]);
        return 'Yes';
    });
    assert.strictEqual(text, 'import random\nimport sys\ntoken = random.random()\n');
    assert.ok(messages.some(m => m.startsWith('warning') && m.includes('has changed')));
    const closed = await run(code, null, null, document => {
        document.close();
        return 'Yes';
    });
    assert.strictEqual(closed, code);
});

test('nothing is written unless the answer is Yes', async () => {
    const code = 'import random\ntoken = random.random()\n';
    for (const answer of ['No', undefined]) {
        assert.strictEqual(await run(code, null, null, () => answer), code);
        assert.ok(messages.some(m => m.includes('No change')));
    }
});

test('imports that go inside the selection', async () => {
    const code = '"""Tokens."""\nimport random\ntoken = random.random()\n';
    const expected = '"""Tokens."""\nimport secrets\nimport random\ntoken = secrets.SystemRandom().random()\n';
    assert.strictEqual(await run(code), expected);
    assert.ok(messages.some(m => m.includes('imports inserted')));
    assert.strictEqual(await run(code, [2, 0], [2, 5]), expected);
    assert.ok(messages.some(m => m.includes('imports inserted')));
});

test('the folder of the document counts', async () => {
    const code = 'import random\ntoken = random.random()\n';
    fs.writeFileSync(path.join(project, 'secrets.py'), 'KEY = 1\n');
    try {
        assert.strictEqual(await run(code), code);
    } finally {
        fs.unlinkSync(path.join(project, 'secrets.py'));
    }
    assert.notStrictEqual(await run(code), code);
});

test('a document that was never saved has no folder', async () => {
    const code = 'import random\ntoken = random.random()\n';
    const [folder, name] = [process.cwd(), file];
    fs.writeFileSync(path.join(project, 'secrets.py'), 'KEY = 1\n');
    process.chdir(project);
    file = 'Untitled-1';
    try {
        assert.notStrictEqual(await run(code), code);
    } finally {
        process.chdir(folder);
        file = name;
        fs.unlinkSync(path.join(project, 'secrets.py'));
    }
});

test('imports go to the right place if the patch adds lines above it', async () => {
    const read = "import os\ndef read(name):\n    return open('images/' + name).read()\nread('a.txt')\n";
    const code = 'import random\ntoken = random.randint(1, 6)\n';
    assert.strictEqual(await run(read + code), await run(read) + await run(code));
});

test('the other cells of a notebook count', async () => {
    const code = 'print("Token")\ntoken = random.randint(1, 6)';
    const patched = 'import secrets\nprint("Token")\ntoken = secrets.SystemRandom().randint(1, 6)';
    for (const other of ['import random\nrandom.seed(42)', 'from numpy import random', 'secrets = {}']) {
        assert.strictEqual(await runOnCell([['%matplotlib inline\n' + other], [code]], 1), code);
        assert.strictEqual(await runOnCell([[code], ['%%time\n' + other]], 0), code);
    }
    // Not so text, commands and other notebooks. The new import goes in the cell.
    const cells = [
        ['import random\r\nimport os', undefined], ['from numpy import random', 'markdown'],
        ['\n%%writefile token_maker.py\nrandom.seed(42)', undefined], [code, undefined], ['# the end', undefined]
    ];
    assert.strictEqual(await runOnCell(cells, 3), patched);
    assert.strictEqual(await runOnCell(cells, 3, [1, 0], [1, 9]), patched);
    cells[3] = ['\n%%time\n' + code];
    assert.strictEqual(await runOnCell(cells, 3, [3, 0], [3, 9]), '\n%%time\n' + patched);
    cells[2] = ['%%writefile token_maker.py\n' + code];
    assert.strictEqual(await runOnCell(cells, 2), '%%writefile token_maker.py\n' + patched);
    cells[0] = ['import random, secrets'];
    assert.strictEqual(await runOnCell(cells, 3), '\n%%time\n' + patched.replace('import secrets\n', ''));
    // The file that this one writes needs its own.
    assert.strictEqual(await runOnCell(cells, 2), '%%writefile token_maker.py\n' + patched);
    // This one uses the names of the others, but they can't use its own.
    const timed = '%%timeit -n 10\n' + code;
    assert.strictEqual(await runOnCell([['import secrets'], [timed]], 1), timed.replace('random.', 'secrets.SystemRandom().'));
    assert.strictEqual(await runOnCell([['secrets = {}'], [timed]], 1), timed);
    assert.strictEqual(await runOnCell([['%%timeit\nimport secrets'], [code]], 1), patched);
});

test('advice without a fix leaves the file alone', async () => {
    const code = 'import os\nos.system(command)\n';
    assert.strictEqual(await run(code), code);
    assert.ok(messages.some(m => m.includes('No automatic fix available')));
});

test('a file that does not compile is analysed, too', async () => {
    const code = [
        'def find(cursor, name):',
        '    query = "SELECT * FROM users WHERE name = \'" + name + "\'"',
        '    cursor.execute(query)',
        '',
        'def other(cursor',
        ''
    ].join('\n');
    for (const [row, isUnsafe] of [[1, true], [4, false]]) {
        assert.strictEqual(await run(code, [row, 0], [row, 9]), code);
        assert.strictEqual(messages.some(m => m.includes('No automatic fix available')), isUnsafe);
    }
});

// ---------------------------------------------------------------------------
// The findings in the editor
// ---------------------------------------------------------------------------
const no = () => 'No';

test('a finding is marked on its line, with what is wrong and a link to the CWE', async () => {
    const document = new Document('import os\n\ndef greet(name):\n    os.popen("echo " + name)  \n');
    await runOn(document, null, null, no);
    assert.deepStrictEqual(marks(document), [[3, 'os.popen("echo " + name)', 'CWE-78']]);
    const [{ message, severity, source, code }] = problems.get(file);
    const [problem, advice] = message.split('\n');
    assert.match(problem, /^Injection: .*command injection/);
    assert.ok(messages.some(m => m.includes(`• ${advice}`)), 'the same advice as in the notification');
    assert.deepStrictEqual([severity, source], [vscode.DiagnosticSeverity.Warning, 'Redlyne']);
    assert.strictEqual(code.target.toString(), 'https://cwe.mitre.org/data/definitions/78.html');

    await runOn(new Document('import random\nx = random.random()\n'), null, null, no);  // nothing secret
    assert.deepStrictEqual([...problems.values()].flat(), []);
});

test('what is wrong is said once if there is no advice, and there can be more than one CWE', async () => {
    const document = new Document('response.set_cookie("id", key)\n');
    await runOn(document, null, null, no);
    assert.deepStrictEqual(marks(document), [[0, 'response.set_cookie("id", key)', 'CWE-614, CWE-1004']]);
    const [{ message, code }] = problems.get(file);
    assert.ok(!message.includes('\n'), message);
    assert.strictEqual(code.target.toString(), 'https://cwe.mitre.org/data/definitions/614.html');
});

test('a selection in the middle of a file', async () => {
    const code = [
        'import yaml',
        'a = yaml.load(x)',
        '',
        'def second(text):',
        '    # the first line to analyse',
        '    b = yaml.load(text)',
        '    return eval(text)',
        '',
        'c = yaml.load(z)',
        ''
    ].join('\n');
    const document = new Document(code);
    await runOn(document, [4, 8], [6, 3], no);
    const expected = [[5, 'b = yaml.load(text)', 'CWE-502'], [6, 'return eval(text)', 'CWE-95']];
    assert.deepStrictEqual(marks(document), expected);
    const other = new Document(code.replace(/\n/g, '\r\n'));
    await runOn(other, [4, 8], [6, 3], no);
    assert.deepStrictEqual(marks(other), expected);
});

test('in a notebook the line is that of the cell', async () => {
    const cells = [
        ['import random\nimport yaml\na = yaml.load(x)'], ['yaml.load(x)', 'markdown'],
        ['print("Token")\ntoken = random.randint(1, 6)\nb = yaml.load(y)']
    ];
    const expected = [[1, 'token = random.randint(1, 6)', 'CWE-330'], [2, 'b = yaml.load(y)', 'CWE-502']];
    await runOnCell(cells, 2, null, null, no);
    assert.deepStrictEqual(marks(editor.document), expected);
    await runOnCell(cells, 2, [2, 0], [2, 5], no);
    assert.deepStrictEqual(marks(editor.document), expected.slice(1));
    assert.strictEqual(problems.size, 1, 'the other cells have none');
    await runOnCell(cells, 2, [2, 0], [2, 5]);
    assert.deepStrictEqual(marks(editor.document), []);
});

test('a finding moves with its line, and goes away when that changes', async () => {
    const [one, two] = [[1, 'a = yaml.load(x)', 'CWE-502'], [3, 'b = yaml.load(y)', 'CWE-502']];
    const at = (line, mark) => [line, ...mark.slice(1)];
    const document = new Document('import yaml\na = yaml.load(x)\nn = 1\nb = yaml.load(y)\n');
    const other = new Document('import yaml\n', 'other');
    await runOn(document, null, null, no);
    const steps = [
        // [what is written, from, to, what is marked then]
        ['0', [2, 4], [2, 5], [one, two]],
        ['c = 2\n', [4, 0], [4, 0], [one, two]],
        ['\n    # why', [1, 16], [1, 16], [one, at(4, two)]],
        ['import os\r\nimport sys\r\n', [0, 0], [0, 0], [at(3, one), at(6, two)]],
        ['\n', [3, 0], [3, 0], [at(4, one), at(7, two)]],
        ['', [1, 0], [4, 0], [one, at(4, two)]],
        ['', [0, 9], [1, 0], [two]],  // the first is on the line above now, after other code
        ['d = 3\nn =', [2, 0], [2, 3], [at(4, two)]],
        [' ', [4, 16], [4, 16], []],
        ['', [4, 16], [4, 17], []]  // (it is as it was, but nothing tells that it still holds)
    ];
    for (const [text, start, end, expected] of steps) {
        document.type(text, start, end);
        other.type('import re\n', [0, 0]);
        assert.deepStrictEqual(marks(document), expected, JSON.stringify([text, start, end, document.text]));
    }
});

test('more than one change at a time', async () => {
    const code = 'import yaml\na = yaml.load(x)\nn = 1\nb = yaml.load(y)\n';
    const change = (text, start, end = start) => ({ range: new Range(new Position(...start), new Position(...end)), text });
    for (const [changes, expected] of [
        [[change('import os\n', [0, 0]), change('m = 0\n', [2, 0])], [2, 5]],
        [[change('import os\n', [0, 0]), change('safe_load', [1, 9], [1, 13])], [4]],
        [[change('', [0, 0], [1, 0]), change('', [2, 0], [3, 0]), change('import yaml\n', [4, 0])], [0, 1]],
        [[change('b = 2\n', [1, 0], [4, 0])], []]
    ]) {
        const document = new Document(code);
        await runOn(document, null, null, no);
        document.apply(changes);
        assert.deepStrictEqual(marks(document).map(([line]) => line), expected, document.text);
    }
    // One of two equal lines is deleted: the other one isn't marked twice.
    const document = new Document('import yaml\na = yaml.load(x)\na = yaml.load(x)\n');
    await runOn(document, null, null, no);
    document.type('', [1, 0], [2, 0]);
    assert.deepStrictEqual(marks(document), [[1, 'a = yaml.load(x)', 'CWE-502']]);
});

test('after the fix only what it leaves is marked, where it is now', async () => {
    const code = [
        '"""Links."""',
        'from flask import redirect, request',
        '',
        'def view():',
        '    target = request.args.get("to")',
        '    token = random.random()',
        '    os.popen("echo " + token)',
        '    return redirect(target)',
        ''
    ];
    const document = new Document(code.join('\n'));
    let before;
    await runOn(document, [4, 0], [7, 10], () => { before = marks(document); return 'Yes'; });
    assert.deepStrictEqual(before.map(([line]) => line), [5, 6, 7, 7]);  // (two rules report the last one)
    const lines = document.lines;
    assert.ok(lines.length > code.length + 1 && lines.includes(code[7]), 'a check is added above the last one');
    const left = lines.indexOf(code[6]);
    assert.ok(left > 6);
    assert.deepStrictEqual(marks(document), [[left, code[6].trim(), 'CWE-78']]);

    const refused = new Document(code.join('\n'));
    await runOn(refused, [4, 0], [7, 10], no);
    assert.deepStrictEqual(marks(refused), before);
});

test('a new analysis removes what the last one has marked, in any file', async () => {
    const code = 'import yaml\na = yaml.load(x)\nb = yaml.load(y)\n';
    const [document, other] = [new Document(code), new Document('x = 1\n', 'other')];
    await runOn(document, null, null, no);
    assert.strictEqual(marks(document).length, 2);
    const nothing = 'error: 🔴 [Redlyne]: No code selected';
    await runOn(document, [0, 3], [0, 3], no, [nothing]);
    assert.strictEqual(marks(document).length, 2, 'that was no analysis');
    await runOn(document, [2, 0], [2, 3], no);
    assert.deepStrictEqual(marks(document).map(([line]) => line), [2]);
    await runOn(other, null, null, no);
    assert.deepStrictEqual([...problems.values()].flat(), []);
});

test('of two analyses at the same time only the last one counts', async () => {
    const [first, second] = ['a = yaml.load(x)\n', 'b = eval(y)\n'].map((code, i) => new Document(code, i));
    const { spawn } = childProcess;
    messages = [];
    onPrompt = no;
    // The first one is slow: it ends after the other.
    const slowly = '[python, ...args] = process.argv.slice(1);'
        + 'setTimeout(() => require("child_process").spawnSync(python, args, { stdio: "inherit" }), 1000)';
    startEngine = (python, args) => spawn(process.execPath, ['-e', slowly, python, ...args]);
    const ends = [];
    const slow = runCommand(first).then(() => ends.push('first'));
    startEngine = spawn;
    await Promise.all([slow, runCommand(second).then(() => ends.push('second'))]);
    assert.deepStrictEqual(ends, ['second', 'first']);
    assert.strictEqual(messages.filter(m => m.includes('Detected vulnerabilities')).length, 2);
    assert.deepStrictEqual([marks(first), marks(second)], [[], [[0, 'b = eval(y)', 'CWE-95']]]);
});

test('nothing is marked if the file changes or is closed during the analysis', async () => {
    const code = 'import yaml\na = yaml.load(x)\n';
    for (const change of [document => document.type('\n', [0, 0]), document => document.close()]) {
        const document = new Document(code);
        const analysis = runOn(document);
        change(document);
        assert.ok(!(await analysis).includes('safe_load'));
        assert.deepStrictEqual([...problems.values()].flat(), []);
        assert.ok(messages.some(m => m.startsWith('warning') && m.includes('during the analysis')));
    }
});

test('nothing stays marked in a file that is closed', async () => {
    const [document, other] = [new Document('a = yaml.load(x)\n'), new Document('', 'other')];
    await runOn(document, null, null, no);
    other.close();
    assert.strictEqual(marks(document).length, 1);
    document.close();
    assert.strictEqual(problems.size, 0);
});

test('the question is one of the notifications that VS Code shows', async () => {
    // Of those that come together it shows three; the others are only in the list behind the bell.
    for (const code of ['import hashlib\nh = hashlib.md5(x)\n', 'import os\nos.system("ls " + x)\nh = hashlib.md5(x)\n']) {
        let shown;
        await run(code, null, null, () => { shown = [...messages]; return 'Yes'; });
        assert.ok(shown.length <= 3, shown.join('\n'));
        assert.ok(shown.at(-1).includes('Do you want to fix the code?'));
    }
});

test('the status bar says that the analysis is running', async () => {
    const document = new Document('a = yaml.load(x)\n');
    const analysis = runOn(document, null, null, no);
    assert.deepStrictEqual(running, [{ location: 10, title: 'Redlyne is running' }]);
    await analysis;
    assert.deepStrictEqual(running, []);
    startEngine = () => childProcess.spawn(process.execPath, ['-e', 'process.exit(3)']);
    try {
        await runOn(document, null, null, no, [
            'error: 🔴 [Redlyne]: Engine exited with code 3: ',
            'error: 🔴 [Redlyne]: Error executing the tool: engine exit 3: '
        ]);
    } finally {
        startEngine = childProcess.spawn;
    }
    assert.deepStrictEqual(running, []);
});

test('an analysis that takes too long is stopped', { timeout: 30000 }, async () => {
    const document = new Document('a = yaml.load(x)\n');
    await runOn(document, null, null, no);
    assert.strictEqual(marks(document).length, 1);
    assert.strictEqual(runEngine.timeLimit, 60);
    let engine;
    startEngine = () => engine = childProcess.spawn(process.execPath, ['-e', 'setInterval(() => {}, 1000)']);
    runEngine.timeLimit = 0.5;
    try {
        await runOn(document, null, null, () => assert.fail('there is nothing to fix'), [
            'error: 🔴 [Redlyne]: Stopped after 0.5 seconds. Try again with fewer lines.'
        ]);
        if (engine.signalCode === null) await new Promise(resolve => engine.on('exit', resolve));
        assert.strictEqual(engine.signalCode, 'SIGKILL');
        await new Promise(resolve => setTimeout(resolve, 100));
        assert.strictEqual(messages.filter(m => m.startsWith('error')).length, 1, 'nothing more is said');
        assert.deepStrictEqual(running, []);
        assert.deepStrictEqual(marks(document), []);
    } finally {
        engine.kill('SIGKILL');
        startEngine = childProcess.spawn;
        runEngine.timeLimit = 60;
    }
    assert.ok((await runOn(document)).includes('safe_load'), 'and the next one works');
});
