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
const { after, beforeEach, test } = require('node:test');

let editor, messages, onPrompt;
let notebooks = [];
let startEngine = childProcess.spawn;
const commands = {};
const problems = new Map();  // what the Problems panel lists for each document
const running = [];  // what the status bar says that is running
const listeners = { change: [], close: [], extensions: [], git: [], open: [], repository: [], save: [], visible: [] };
const settings = { checkNewLines: false };  // (the tests of the command want nothing else to run)
let git;  // the extension for Git that comes with VS Code
let documents = [];  // those that are open, for VS Code
let clipboard;
let folder;  // the workspace
let offers;  // who is asked for what the light bulb of a line has
let visible = [];  // .. and those that the user sees

class Position {
    constructor(line, character) { this.line = line; this.character = character; }
}
class Range {
    constructor(start, end) { this.start = start; this.end = end; }
}
class Diagnostic {
    constructor(range, message, severity) { Object.assign(this, { range, message, severity }); }
}
class CodeAction {
    constructor(title, kind) { Object.assign(this, { title, kind }); }
}
class WorkspaceEdit {
    constructor() { this.edits = []; }
    insert(uri, position, text) { this.replace(uri, new Range(position, position), text); }
    replace(uri, range, text) { this.edits.push({ range, text }); }
}

class Document {
    constructor(text, cell, languageId = 'python') {
        Object.assign(this, { text, languageId, version: 1, isClosed: false, isDirty: false, isUntitled: false });
        this.uri = {
            fsPath: file, scheme: cell === undefined ? 'file' : 'vscode-notebook-cell',
            toString: () => cell === undefined ? file : `vscode-notebook-cell:${file}#${cell}`
        };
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
    apply(edits, isDirty = true) {
        this.isDirty = isDirty;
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
    open() {
        documents.push(this);
        listeners.open.forEach(listener => listener(this));
        return this;
    }
    /** The user sees this document, and no others. */
    show() {
        visible = [{ document: this }];
        listeners.visible.forEach(listener => listener(visible));
        return this;
    }
    save() {
        this.isDirty = false;
        listeners.save.forEach(listener => listener(this));
    }
    /** Another program writes the file, and VS Code reads it again. */
    rewrite(text) {
        const last = this.lines.length - 1;
        this.apply([{ range: new Range(new Position(0, 0), new Position(last, this.lines[last].length)), text }], false);
    }
    close() {
        this.isClosed = true;
        documents = documents.filter(document => document !== this);
        visible = visible.filter(({ document }) => document !== this);
        listeners.close.forEach(listener => listener(this));
    }
}

const say = kind => (message, ...buttons) => {
    messages.push(`${kind}: ${message}`);
    return Promise.resolve(buttons.length ? onPrompt() : undefined);
};
const listen = kind => listener => {
    listeners[kind].push(listener);
    return { dispose: () => { listeners[kind] = listeners[kind].filter(other => other !== listener); } };
};
const vscode = {
    Position, Range, WorkspaceEdit, Diagnostic, CodeAction,
    CodeActionKind: { QuickFix: 'quickfix' },
    env: { clipboard: { writeText: async text => { clipboard = text; } } },
    DiagnosticSeverity: { Error: 0, Warning: 1 },
    ProgressLocation: { Window: 10 },
    Uri: { parse: text => ({ toString: () => text }), file: fsPath => ({ fsPath, scheme: 'file', toString: () => fsPath }) },
    commands: {
        registerCommand: (name, command) => {
            commands[name] = command;
            return { dispose: () => { delete commands[name]; } };
        },
        executeCommand: async (name, ...args) => commands[name](...args)
    },
    languages: {
        registerCodeActionsProvider: (selector, provider) => {
            assert.strictEqual(selector, '*');
            offers = provider;
            return { dispose: () => { offers = undefined; } };
        },
        createDiagnosticCollection: () => ({
            set: (uri, list) => { problems.set(uri.toString(), list); },
            delete: uri => problems.delete(uri.toString()),
            dispose: () => problems.clear()
        })
    },
    extensions: { getExtension: id => id === 'vscode.git' ? git : undefined, onDidChange: listen('extensions') },
    window: {
        get activeTextEditor() { return editor; },
        get visibleTextEditors() { return visible; },
        onDidChangeVisibleTextEditors: listen('visible'),
        showInformationMessage: say('info'), showWarningMessage: say('warning'), showErrorMessage: say('error'),
        setStatusBarMessage: text => { messages.push(`status bar: ${text}`); },
        withProgress: (options, task) => {
            running.push(options);
            return task().finally(() => running.splice(running.indexOf(options), 1));
        }
    },
    workspace: {
        onDidChangeTextDocument: listen('change'), onDidCloseTextDocument: listen('close'),
        onDidOpenTextDocument: listen('open'), onDidSaveTextDocument: listen('save'),
        get textDocuments() { return documents; },
        // (as VS Code does: all of the path, if it isn't a file of the workspace)
        asRelativePath: uri => uri.scheme === 'file' && folder ? path.relative(folder, uri.fsPath) : uri.fsPath,
        getConfiguration: section => ({ get: name => { assert.strictEqual(section, 'redlyne'); return settings[name]; } }),
        get notebookDocuments() { return notebooks; },
        applyEdit: edit => { editor.document.apply(edit.edits); return Promise.resolve(true); }
    }
};
const load = Module._load;
const standIns = { vscode, child_process: { ...childProcess, spawn: (...args) => startEngine(...args) } };
Module._load = (name, ...rest) => standIns[name] || load(name, ...rest);
const { activate, deactivate } = require('../extension');
const runEngine = require('../src/execPatchitpy');
const { blocksAround } = require('../src/AskAssistant');
const CheckNewLines = require('../src/CheckNewLines');
const linesBefore = require('../src/newLines');

// A temporary folder of our own, to see what is left in it.
const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'redlyne-test-'));
// Where the document is: only its name and folder matter.
const project = fs.mkdtempSync(path.join(os.tmpdir(), 'redlyne-project-'));
let file = path.join(project, 'app.py');
const installed = fs.mkdtempSync(path.join(os.tmpdir(), 'redlyne-installed-'));
const subscriptions = [];
activate({ extensionPath: installed, subscriptions });
const onSave = subscriptions.find(subscription => subscription instanceof CheckNewLines);
Object.assign(process.env, { TMPDIR: temp, TEMP: temp, TMP: temp });
beforeEach(() => problems.clear());  // (the tests don't close their documents)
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

/** Start the engine with `spawn`, but a second later. */
function slowly(spawn) {
    const wait = '[python, ...args] = process.argv.slice(1);'
        + 'setTimeout(() => require("child_process").spawnSync(python, args, { stdio: "inherit" }), 1000)';
    return (python, args) => spawn(process.execPath, ['-e', wait, python, ...args]);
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

test('without advice an alert says what must be true afterwards, for each of its CWE', async () => {
    const document = new Document('response.set_cookie("id", key)\n');
    await runOn(document, null, null, no);
    assert.deepStrictEqual(marks(document), [[0, 'response.set_cookie("id", key)', 'CWE-614, CWE-1004']]);
    const [{ message, code }] = problems.get(file);
    const [problem, wanted, ...others] = message.split('\n');
    assert.match(problem, /^[^:]+: \S/);
    assert.match(wanted, /^What must be true once it is corrected: .*HTTPS; .*cookie$/);
    assert.deepStrictEqual(others, []);
    assert.strictEqual(code.target.toString(), 'https://cwe.mitre.org/data/definitions/614.html');
});

test('a defect that more than one rule reports is marked once, with the best advice', async () => {
    const document = new Document('import os\nfrom flask import request\nname = request.args["name"]\nos.system("ls " + name)\n'
        + 'a = hashlib.md5(x), hashlib.sha1(x)\n');
    await runOn(document, null, null, no);
    assert.deepStrictEqual(marks(document).map(([line, , cwe]) => [line, cwe]), [[3, 'CWE-78'], [4, 'CWE-328'], [4, 'CWE-328']]);
    assert.match(problems.get(file)[0].message, /^Injection: Command injection .*\n.*subprocess\.run/);
    assert.ok(!problems.get(file)[0].message.includes('What must be true'), 'advice is enough');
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
    assert.deepStrictEqual(before.map(([line]) => line), [5, 6, 7]);
    const lines = document.lines;
    assert.ok(lines.length > code.length + 1 && lines.includes(code[7]), 'a check is added above the last one');
    const left = lines.indexOf(code[6]);
    assert.ok(left > 6);
    assert.deepStrictEqual(marks(document), [[left, code[6].trim(), 'CWE-78']]);

    const refused = new Document(code.join('\n'));
    await runOn(refused, [4, 0], [7, 10], no);
    assert.deepStrictEqual(marks(refused), before);
});

test('a new analysis replaces what is marked in the lines that it reads', async () => {
    const code = 'import yaml\na = yaml.load(x)\nb = yaml.load(y)\n';
    const [document, other] = [new Document(code), new Document('x = 1\n', 'other')];
    await runOn(document, null, null, no);
    assert.strictEqual(marks(document).length, 2);
    const nothing = 'error: 🔴 [Redlyne]: No code selected';
    await runOn(document, [0, 3], [0, 3], no, [nothing]);
    assert.strictEqual(marks(document).length, 2, 'that was no analysis');
    for (const [where, start, end] of [[document, [2, 0], [2, 3]], [document, [0, 0], [0, 3]], [other, null, null]]) {
        await runOn(where, start, end, no);
        assert.deepStrictEqual(marks(document).map(([line]) => line), [1, 2]);
    }
    // After a patch the others are where they were, and what it has mended is not marked.
    const long = new Document('"""Links."""\n\na = yaml.load(x)\nh = hashlib.md5(y)\nb = 1\nd = yaml.load(z)\n');
    await runOn(long, null, null, no);
    const before = marks(long);
    assert.deepStrictEqual(before.map(([line]) => line), [2, 3, 5]);
    await runOn(long, [2, 0], [2, 3]);
    assert.ok(long.text.includes('safe_load(x)'));
    const moved = long.lines.indexOf('h = hashlib.md5(y)') - 3;
    assert.deepStrictEqual(marks(long), before.slice(1).map(([line, ...rest]) => [line + moved, ...rest]));
    await runOn(long, [3 + moved, 0], [3 + moved, 3]);
    assert.deepStrictEqual(marks(long).map(([, text]) => text), ['d = yaml.load(z)']);
});

test('two analyses of a file at the same time', async () => {
    const document = new Document('a = yaml.load(x)\nb = eval(y)\n');
    const { spawn } = childProcess;
    messages = [];
    onPrompt = no;
    startEngine = slowly(spawn);  // the first one ends after the other
    const ends = [];
    const slow = runCommand(document, [0, 0], [0, 3]).then(() => ends.push('first'));
    startEngine = spawn;
    await Promise.all([slow, runCommand(document, [1, 0], [1, 3]).then(() => ends.push('second'))]);
    assert.deepStrictEqual(ends, ['second', 'first']);
    assert.strictEqual(messages.filter(m => m.includes('Detected vulnerabilities')).length, 2);
    assert.deepStrictEqual(marks(document), [[0, 'a = yaml.load(x)', 'CWE-502'], [1, 'b = eval(y)', 'CWE-95']]);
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

// ---------------------------------------------------------------------------
// The analysis when a file is saved
// ---------------------------------------------------------------------------
const OLD = 'import yaml\na = yaml.load(x)\n';
const A = [1, 'a = yaml.load(x)', 'CWE-502'];

/** Run `steps` with the analysis on, and count how often the engine starts. */
async function savingFiles(steps) {
    let starts = 0;
    messages = [];
    settings.checkNewLines = true;
    CheckNewLines.delay = 30;
    startEngine = (...args) => { starts += 1; return childProcess.spawn(...args); };
    try {
        await steps(() => starts);
        assert.deepStrictEqual(fs.readdirSync(temp), [], 'the copy of the document must be deleted');
    } finally {
        await onSave.work;
        [...documents].forEach(document => document.close());
        assert.deepStrictEqual([onSave.opened.size, onSave.old.size, onSave.timers.size], [0, 0, 0]);
        Object.assign(settings, { checkNewLines: false });
        startEngine = childProcess.spawn;
        git = undefined;
    }
}

async function save(document) {
    document.save();
    await onSave.work;
    return marks(document);
}

/** The extension for Git, in a repository whose last commit has `committed` (nothing: it has no such file). */
function gitWith(committed, { HEAD = { commit: 'c0ffee' }, isActive = true, error, changes = {}, was = file } = {}) {
    const find = async (ref, name) => {
        assert.deepStrictEqual([ref, name], ['HEAD', was]);
        if (error) throw new Error(error);
        if (committed === undefined) throw Object.assign(new Error(), { gitErrorCode: 'UnknownPath' });
        return committed;
    };
    // (show() says that it has failed, but not why)
    const show = (...args) => find(...args).catch(() => { throw new Error('Could not show object.'); });
    const state = {
        HEAD, indexChanges: [], workingTreeChanges: [], untrackedChanges: [], mergeChanges: [], ...changes,
        onDidChange: listen('git')
    };
    const repository = { state, show, getObjectDetails: find };
    const api = {
        repositories: [repository], getRepository: () => api.repositories[0] || null, onDidOpenRepository: listen('repository')
    };
    const extension = { isActive, exports: { getAPI: () => api }, activate: async () => extension.exports };
    return extension;
}

/** What the light bulb of a line (from 0) offers. */
function bulb(document, row) {
    const at = new Position(row, 0);
    const diagnostics = (problems.get(document.uri.toString()) || []).filter(({ range }) => range.start.line === row);
    return offers.provideCodeActions(document, new Range(at, at), { diagnostics: [...diagnostics, { source: 'Pylance' }] });
}

/** Choose what the light bulb offers, and return what is copied. */
async function choose({ command: { command, arguments: args } }) {
    clipboard = undefined;
    await commands[command](...args);
    return clipboard;
}

test('the light bulb copies a request for the assistant, with the function around the problem', async () => {
    const document = new Document('import yaml\nfrom flask import request, send_file\n\n@app.route("/get")\ndef get():\n'
        + '    name = request.args["name"]\n\n    return send_file("reports/" + name)\n\n\n# Read it\ndef read(x):\n'
        + '    return yaml.load(x)\n').open();
    await runOn(document, null, null, no);
    assert.deepStrictEqual(bulb(document, 0), []);
    const [one, all, ...others] = bulb(document, 7);
    assert.deepStrictEqual(others, []);
    assert.deepStrictEqual([one.kind, one.diagnostics.map(({ source }) => source)], ['quickfix', ['Redlyne']]);

    messages = [];
    let text = await choose(one);
    assert.deepStrictEqual(messages, ['info: 🔴 [Redlyne]: Copied. Paste it into your AI assistant']);
    assert.match(text, /reports this in `app\.py`:\n\n- Line 8, CWE-22: .*\n\nWhat must be true afterwards:\n- CWE-22: .*folder/);
    assert.ok(text.includes('Lines 4 to 8:\n\n```python\n@app.route("/get")\ndef get():\n    name = request.args["name"]\n\n'
        + '    return send_file("reports/" + name)\n```\n\nLook at the code first.'), text);
    assert.ok(!text.includes('yaml'), text);

    text = await choose(all);
    assert.match(all.title, /all 2 problems/);
    assert.match(text, /\n- Line 13, CWE-502: .*\n {2}Advice: .*safe_load/);
    assert.ok(text.includes('Lines 12 to 13:\n\n```python\ndef read(x):\n'), text);

    document.type('#', [7, 0]);  // the problem isn't there any more
    assert.deepStrictEqual(bulb(document, 7), []);
    assert.strictEqual(await choose(one), undefined);
    document.close();
    assert.strictEqual(await choose(all), undefined);
});

test('a secret does not get into the request', async () => {
    const document = new Document('import yaml\ndef read(x):\n    password = "Tr0ub4dor&3"\n    return yaml.load(x)\n').open();
    await runOn(document, null, null, no);
    for (const row of [2, 3]) {
        for (const offer of bulb(document, row)) {
            const text = await choose(offer);
            assert.ok(!text.includes('Tr0ub4dor'), text);
            assert.ok(text.includes('\n    # (left out by Redlyne: there is a secret on this line)\n    return yaml.load(x)\n'), text);
        }
    }
    document.close();
});

test('if there is no patch the notification offers to copy the request', async () => {
    const document = new Document('response.set_cookie("id", key)  # ```\n').open();
    clipboard = undefined;
    await runOn(document, null, null, () => 'Copy request for AI');
    await new Promise(resolve => setImmediate(resolve));
    assert.match(clipboard, /- Line 1, CWE-614, CWE-1004: .*\n\nWhat must be true afterwards:\n- CWE-614: .*HTTPS\n- CWE-1004: .*cookie\n/);
    assert.ok(clipboard.includes('Line 1:\n\n````python\nresponse.set_cookie("id", key)  # ```\n````\n'), clipboard);
    clipboard = undefined;
    await runOn(document, null, null, () => undefined);
    assert.strictEqual(clipboard, undefined);
    document.close();
});

test('the request has no folders of the computer in it', async () => {
    const code = 'import yaml\nyaml.load(x)\n';
    const document = new Document(code).open();
    await runOn(document, null, null, no);
    assert.match(await choose(bulb(document, 1)[0]), /reports this in `app\.py`:/);
    folder = path.dirname(project);
    try {
        const name = path.relative(folder, file);
        assert.ok((await choose(bulb(document, 1)[0])).includes(`reports this in \`${name}\`:`));
        const cell = new Document(code, 1).open();
        await runOn(cell, null, null, no);
        assert.ok((await choose(bulb(cell, 1)[0])).includes(`reports this in a cell of \`${name}\`:`));
        cell.close();
    } finally {
        folder = undefined;
        document.close();
    }
});

test('the lines around a problem', () => {
    const block = (text, ...rows) => blocksAround(text.split('\n'), rows);
    const numbers = Array.from({ length: 200 }, (_, i) => `x${i} = ${i}`);
    assert.deepStrictEqual(block('a\nb', 1), [[0, 1]]);
    assert.deepStrictEqual(block(numbers.join('\n'), 50, 57, 120), [[45, 62], [115, 125]]);
    assert.deepStrictEqual(block('class A:\n  def f(\n    self\n  ):\n    if x:\n      a()\n\n    b()\n  # g\n  def g(self): pass', 5), [[1, 7]]);
    assert.deepStrictEqual(block('def f():\n  def g():\n    a\n  b\nc', 2), [[1, 2]]);
    assert.deepStrictEqual(block('def f():\n  def g():\n    a\n  b\nc', 3), [[0, 3]]);
    assert.deepStrictEqual(block('@a\n@b\nasync def f():\n\tc\nd', 0), [[0, 3]]);
    const [[first, last]] = block(['def f():', ...numbers.map(line => `    ${line}`)].join('\n'), 100);
    assert.deepStrictEqual([first, last], [70, 130]);
});

test('which lines are new', () => {
    for (const [before, after, expected] of [
        ['a\nb\nc', 'a\nb\nc', [0, 1, 2]],
        ['a\nb\nc', 'a\r\nx\r\nb\r\nc', [0, -1, 1, 2]],
        ['a\nb\nc', 'a\nB\nc', [0, -1, 2]],
        ['a\nb\nc', 'c', [2]],
        ['', 'a\nb', [-1, -1]],
        ['a\n', 'b\n', [-1, 1]],
        ['f\n}\n\ng\n}\n', 'f\n}\n\nh\n}\n\ng\n}\n', [0, 1, 2, -1, -1, -1, 3, 4, 5]],
        ['a\nb\nc\nd', 'c\nd\na\nb', [-1, -1, 0, 1]]
    ]) assert.deepStrictEqual(linesBefore(before, after), expected, JSON.stringify([before, after]));
});

test('when a file is saved only what is new in it is marked, and nothing pops up', () => savingFiles(async starts => {
    const document = new Document(OLD).open();
    assert.deepStrictEqual(await save(document), []);
    assert.strictEqual(starts(), 0, 'there is nothing new to look at');
    document.type('b = eval(y)\n', [2, 0]);
    assert.deepStrictEqual(marks(document), [], 'not while typing');
    document.save();
    await new Promise(resolve => setTimeout(resolve, 20));
    assert.deepStrictEqual([starts(), running], [1, []], 'not even in the status bar');
    await onSave.work;
    assert.deepStrictEqual(marks(document), [[2, 'b = eval(y)', 'CWE-95']]);
    document.type('import os\n', [0, 0]);
    assert.deepStrictEqual(await save(document), [[3, 'b = eval(y)', 'CWE-95']]);
    document.type('1', [3, 9], [3, 10]);
    assert.deepStrictEqual(await save(document), []);
    document.type(' ', [2, 16]);
    assert.deepStrictEqual(await save(document), [[2, 'a = yaml.load(x)', 'CWE-502']], 'that line is new, too');
    assert.deepStrictEqual([messages, running], [[], []]);
}));

test('in a Git repository what is new is what has changed since the last commit', () => savingFiles(async starts => {
    const code = OLD + 'b = eval(y)\n';
    const B = [2, 'b = eval(y)', 'CWE-95'];
    const change = { uri: { fsPath: file } };
    for (const [extension, expected] of [
        [gitWith(OLD), [B]],
        [gitWith(OLD.replace(/\n/g, '\r\n')), [B]],
        [gitWith(code), []],
        [gitWith(undefined, { changes: { untrackedChanges: [change] } }), [A, B]],  // a new file
        [gitWith(undefined), []],  // one that Git ignores, or that is in another repository
        [gitWith(undefined, { HEAD: { name: 'main' } }), [A, B]],  // a new repository
        // Git can't tell: then what is new since the file was opened
        [gitWith(OLD, { error: 'Git has failed' }), []],
        [gitWith(OLD, { HEAD: null }), []],
        [gitWith(OLD, { isActive: false }), []],
        [{ isActive: true, exports: { getAPI: () => { throw new Error('Git model not found'); } } }, []]
    ]) {
        git = extension;
        const document = new Document(code).open();
        assert.deepStrictEqual(await save(document), expected);
        document.close();
    }
    // A commit makes old what was new.
    git = gitWith(OLD);
    const document = new Document(code).open();
    assert.deepStrictEqual(await save(document), [B]);
    const before = starts();
    document.type('c = 1\n', [3, 0]);
    assert.deepStrictEqual(await save(document), [B]);
    assert.strictEqual(starts() - before, 1, 'the old text has not changed');
}));

test('the text before a link is not where it goes', { skip: process.platform === 'win32' }, () => savingFiles(async () => {
    git = gitWith('somewhere/else.py');
    fs.symlinkSync(path.join(project, 'else.py'), file);
    try {
        const document = new Document(OLD).open();
        assert.deepStrictEqual(await save(document), []);
        document.type('b = eval(y)\n', [2, 0]);
        assert.deepStrictEqual(await save(document), [[2, 'b = eval(y)', 'CWE-95']]);
    } finally {
        fs.unlinkSync(file);
    }
}));

test('a file is checked when the user opens it, if Git lists it among the changes', () => savingFiles(async starts => {
    const code = OLD + 'b = eval(y)\n';
    const B = [2, 'b = eval(y)', 'CWE-95'];
    const change = { uri: { fsPath: file } };
    const look = async document => {
        document.show();
        await onSave.work;
        return marks(document);
    };
    for (const [extension, expected] of [
        [gitWith(OLD, { changes: { workingTreeChanges: [change] } }), [B]],
        [gitWith(OLD, { changes: { indexChanges: [change] } }), [B]],
        [gitWith(OLD, { changes: { mergeChanges: [change] } }), [B]],
        [gitWith(undefined, { changes: { untrackedChanges: [change] } }), [A, B]],
        [gitWith(undefined, { changes: { workingTreeChanges: [change] }, HEAD: { name: 'main' } }), [A, B]]
    ]) {
        git = extension;
        const document = new Document(code).open();
        assert.deepStrictEqual(marks(document), [], 'not before it is shown');
        assert.deepStrictEqual(await look(document), expected);
        const before = starts();
        assert.deepStrictEqual(await look(document), expected);
        assert.strictEqual(starts(), before, 'once is enough');
        document.close();
    }
    // A file with another name has the lines that it had before.
    const was = path.join(project, 'old.py');
    const moved = { uri: { fsPath: file }, originalUri: { fsPath: was }, renameUri: { fsPath: file } };
    git = gitWith(OLD, { changes: { indexChanges: [moved] }, was });
    const renamed = new Document(code).open();
    assert.deepStrictEqual(await look(renamed), [B]);
    renamed.close();

    const before = starts();
    const other = { uri: { fsPath: path.join(project, 'other.py') } };
    for (const extension of [
        gitWith(undefined, { changes: { workingTreeChanges: [other] } }),  // Git ignores the file
        gitWith(OLD, { HEAD: null, changes: { workingTreeChanges: [change] } }),
        gitWith(OLD, { isActive: false, changes: { workingTreeChanges: [change] } }),
        undefined
    ]) {
        git = extension;
        const document = new Document(code).open();
        assert.deepStrictEqual(await look(document), []);
        document.close();
    }
    git = gitWith(OLD, { changes: { workingTreeChanges: [change] } });
    settings.checkNewLines = false;
    const document = new Document(code).open();
    assert.deepStrictEqual(await look(document), []);
    assert.strictEqual(starts(), before);
    settings.checkNewLines = true;
    assert.deepStrictEqual(await look(document), [B]);
    document.close();

    // VS Code and Git can write the name of a folder in two ways where that is the same folder.
    git = gitWith(OLD, { changes: { workingTreeChanges: [{ uri: { fsPath: file.toUpperCase() } }] } });
    const same = new Document(code).open();
    assert.deepStrictEqual(await look(same), process.platform === 'linux' ? [] : [B]);
    assert.deepStrictEqual(messages, []);
}));

test('the files that VS Code shows before Git has read the repository are checked, too', () => savingFiles(async () => {
    const isListening = () => listeners.git.length + listeners.repository.length;
    const before = isListening();
    git = gitWith(OLD);
    const api = git.exports.getAPI();
    const [repository] = api.repositories.splice(0);
    const document = new Document(OLD + 'b = eval(y)\n').open().show();
    await onSave.followGit();
    assert.strictEqual(onSave.work, null);
    api.repositories.push(repository);
    listeners.repository.forEach(listener => listener(repository));
    assert.strictEqual(onSave.work, null, 'it has not been read yet');
    repository.state.workingTreeChanges.push({ uri: { fsPath: file } });
    listeners.git.forEach(listener => listener());
    await onSave.work;
    assert.deepStrictEqual(marks(document), [[2, 'b = eval(y)', 'CWE-95']]);
    document.close();

    const next = new Document(OLD + 'b = eval(y)\n').open();
    visible = [{ document: next }];
    await onSave.followGit();  // it has read the repository before Redlyne starts
    await onSave.work;
    assert.deepStrictEqual(marks(next), [[2, 'b = eval(y)', 'CWE-95']]);
    assert.strictEqual(isListening() - before, 4, 'to one more repository and to what each of them changes');
    next.close();

    // It was saved before, when Git couldn't tell what is new.
    git = gitWith(OLD, { HEAD: null });
    const { state } = git.exports.getAPI().repositories[0];
    const saved = new Document(OLD + 'b = eval(y)\n').open().show();
    await onSave.followGit();
    assert.deepStrictEqual(await save(saved), []);
    Object.assign(state, { HEAD: { commit: 'c0ffee' }, workingTreeChanges: [{ uri: { fsPath: file } }] });
    listeners.git.forEach(listener => listener());
    await onSave.work;
    assert.deepStrictEqual(marks(saved), [[2, 'b = eval(y)', 'CWE-95']]);
    saved.close();

    git = { activate: async () => ({ getAPI: () => { throw new Error('Git model not found'); } }) };
    await assert.rejects(onSave.followGit(), /Git model/);
}));

test('Git is off until the user trusts the folder', () => savingFiles(async () => {
    git = undefined;
    const document = new Document(OLD + 'b = eval(y)\n').open().show();
    listeners.extensions.forEach(listener => listener());  // it was another extension
    assert.strictEqual(listeners.extensions.length, 1);
    git = gitWith(OLD, { changes: { workingTreeChanges: [{ uri: { fsPath: file } }] } });
    listeners.extensions.forEach(listener => listener());
    await new Promise(resolve => setImmediate(resolve));
    await onSave.work;
    assert.deepStrictEqual(marks(document), [[2, 'b = eval(y)', 'CWE-95']]);
    assert.strictEqual(listeners.extensions.length, 0);
}));

test('a new line can make an old one unsafe', () => savingFiles(async () => {
    const code = 'import os\nfrom flask import request\ndef show():\n    name = "a"\n    os.system("ls " + name)\n    eval(other)\n';
    const document = new Document(code).open();
    document.type('request.args["name"]', [3, 11], [3, 14]);
    const found = await save(document);
    assert.deepStrictEqual(found[0], [4, 'os.system("ls " + name)', 'CWE-78']);
    assert.strictEqual(found.length, 1, 'eval() was there before');
}));

test('what the command has marked stays when the file is saved, as long as it holds', () => savingFiles(async () => {
    const document = new Document(OLD + 'b = eval(y)\n').open();
    await runOn(document, null, null, no);
    const B = [2, 'b = eval(y)', 'CWE-95'];
    messages = [];
    assert.deepStrictEqual(await save(document), [A, B]);
    document.type('# data\n', [0, 0]);
    document.type('c = eval(z)\n', [4, 0]);
    assert.deepStrictEqual(await save(document), [[2, ...A.slice(1)], [3, ...B.slice(1)], [4, 'c = eval(z)', 'CWE-95']]);
    document.type('ast.literal_eval(y)', [3, 4], [3, 11]);
    assert.deepStrictEqual(await save(document), [[2, ...A.slice(1)], [4, 'c = eval(z)', 'CWE-95']]);
    assert.deepStrictEqual(messages, []);
}));

test('the file can change or be closed while it is checked', () => savingFiles(async () => {
    const code = OLD + 'b = eval(y)\nc = eval(z)\n';
    git = gitWith('import yaml\n');
    const steps = [
        [document => document.type('\n\n', [0, 0]), [3, 4, 5]],
        [document => document.type('1', [2, 9], [2, 10]), [1, 3]],
        [document => { document.type('\n', [1, 0]); document.type('', [0, 0], [1, 0]); }, [1, 2, 3]],
        [document => { document.type('d = eval(x)\n', [4, 0]); document.save(); }, [1, 2, 3, 4]],
        [document => document.close(), []]
    ];
    for (const [change, expected] of steps) {
        const document = new Document(code).open();
        document.save();
        await new Promise(resolve => setTimeout(resolve, 20));
        change(document);
        await onSave.work;
        assert.deepStrictEqual(marks(document).map(([line]) => line), expected);
        document.close();
    }
}));

test('the command and the analysis of new lines do not get in each other\'s way', () => savingFiles(async starts => {
    const code = OLD + 'b = eval(y)\nc = eval(z)\n';
    git = gitWith('import yaml\n');
    const lines = document => marks(document).map(([line]) => line);
    const marked = new Document(code).open();
    assert.deepStrictEqual(await save(marked).then(() => lines(marked)), [1, 2, 3]);
    await runOn(marked, [2, 0], [2, 3], no);
    assert.deepStrictEqual(lines(marked), [1, 2, 3]);
    await runOn(marked, [1, 0], [1, 3]);
    assert.ok(marked.text.includes('safe_load'));
    assert.deepStrictEqual(marks(marked).map(([, text]) => text), ['b = eval(y)', 'c = eval(z)']);
    marked.close();

    // The command starts in the meantime, and ends first.
    messages = [];
    const document = new Document(code).open();
    const start = startEngine;
    startEngine = slowly(start);
    document.save();
    await new Promise(resolve => setTimeout(resolve, 20));
    startEngine = start;
    onPrompt = () => 'Yes';
    await runCommand(document, [1, 0], [1, 3]);
    assert.ok(onSave.work);
    const before = starts();
    await onSave.work;
    assert.ok(starts() > before, 'it looks again at what the command has left');
    assert.ok(document.text.includes('safe_load'));
    assert.deepStrictEqual(marks(document).map(([, text]) => text), ['b = eval(y)', 'c = eval(z)']);
}));

test('nothing is left behind when VS Code closes', { timeout: 30000 }, () => savingFiles(async () => {
    const document = new Document('').open();
    document.type('b = eval(y)\n', [0, 0]);
    let engine;
    startEngine = () => engine = childProcess.spawn(process.execPath, ['-e', 'setInterval(() => {}, 1000)']);
    document.save();
    await new Promise(resolve => setTimeout(resolve, 20));
    assert.strictEqual(fs.readdirSync(temp).length, 1);
    deactivate();
    assert.deepStrictEqual(fs.readdirSync(temp), []);
    await onSave.work;
    assert.strictEqual(engine.signalCode, 'SIGKILL');
    onSave.hasExplained = false;
}));

test('a file that another program writes is checked, too', () => savingFiles(async starts => {
    const document = new Document(OLD).open();
    const wait = () => new Promise(resolve => setTimeout(resolve, CheckNewLines.delay + 20)).then(() => onSave.work);
    document.rewrite(OLD + 'b = eval(\n');  // it hasn't finished yet
    document.rewrite(OLD + 'b = eval(y)\n');
    await wait();
    assert.deepStrictEqual(marks(document), [[2, 'b = eval(y)', 'CWE-95']]);
    const before = starts();
    document.type('c = eval(z)\n', [3, 0]);
    await wait();
    document.apply([{ range: new Range(new Position(0, 0), new Position(0, 0)), text: '#' }], false);
    document.isDirty = true;  // (VS Code says it a little later)
    await wait();
    assert.strictEqual(starts(), before, 'what is typed has to be saved');
}));

test('files that are saved together are checked one after the other', () => savingFiles(async starts => {
    const name = file;
    const all = ['one.py', 'two.py', 'three.py'].map(other => {
        file = path.join(project, other);
        return new Document('').open();
    });
    file = name;
    for (const document of all) {
        document.type('b = eval(y)\n', [0, 0]);
        for (let i = 0; i < 5; i++) document.save();
    }
    await onSave.work;
    assert.deepStrictEqual(all.map(marks), all.map(() => [[0, 'b = eval(y)', 'CWE-95']]));
    assert.ok(starts() <= 4, `${starts()} starts`);
    all[0].type('\n', [0, 0]);
    await save(all[0]);
    assert.deepStrictEqual(all.map(document => marks(document).length), [1, 1, 1]);
}));

test('a new document that gets its name when it is saved is all new', () => savingFiles(async () => {
    const untitled = Object.assign(new Document(OLD, 'untitled'), { isUntitled: true });
    untitled.open();
    const document = new Document(OLD).open();
    untitled.close();
    assert.deepStrictEqual(await save(document), [A]);
}));

test('no other files are checked, and none if the user does not want it', () => savingFiles(async starts => {
    for (const document of [new Document('', undefined, 'markdown'), new Document('', 0)]) {
        document.open().type('b = eval(y)\n', [0, 0]);
        assert.deepStrictEqual(await save(document), []);
    }
    settings.checkNewLines = false;
    const document = new Document('').open();
    document.type('b = eval(y)\n', [0, 0]);
    assert.deepStrictEqual(await save(document), []);
    assert.strictEqual(starts(), 0);
    settings.checkNewLines = true;
    assert.deepStrictEqual(await save(document), [[0, 'b = eval(y)', 'CWE-95']]);
}));

test('if it does not work the user is told once', () => savingFiles(async () => {
    const document = new Document('').open();
    document.type('b = eval(y)\n', [0, 0]);
    startEngine = () => childProcess.spawn(path.join(project, 'no-such-python'));
    for (let i = 0; i < 3; i++) assert.deepStrictEqual(await save(document), []);
    assert.strictEqual(messages.length, 1, messages.join('\n'));
    assert.match(messages[0], /^warning: .*can't be checked\. .*no-such-python/);
    startEngine = childProcess.spawn;
    assert.deepStrictEqual(await save(document), [[0, 'b = eval(y)', 'CWE-95']], 'it is tried again');

    let starts = 0;
    messages = [];
    startEngine = () => { starts += 1; return childProcess.spawn(process.execPath, ['-e', 'setInterval(() => {}, 1000)']); };
    assert.strictEqual(runEngine.silentTimeLimit, 10);
    runEngine.silentTimeLimit = 0.2;
    try {
        for (let i = 0; i < 3; i++) await save(document);
    } finally {
        runEngine.silentTimeLimit = 10;
    }
    assert.deepStrictEqual([starts, messages], [1, ['status bar: Redlyne: this file is too long, its new lines are not checked']]);
}));
