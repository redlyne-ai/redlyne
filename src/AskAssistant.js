const path = require('path');
const vscode = require('vscode');

const { nameOf } = require('./Diagnostics');
const goals = require('../launch_tool/goals.json');


// A secret that is written in the code is not for an assistant.
const SECRETS = ['CWE-259', 'CWE-321', 'CWE-798'];
// Of the code around a problem: more would hide it, and who pastes the request has to read it.
const MOST_LINES = 60;


/**
 * Offers, in the light bulb of a line that is marked, to copy a request for the
 * AI assistant of the user: what is wrong there, what to do about it or what must be
 * true afterwards, and the code around it.
 *
 * It only goes to the clipboard. Redlyne sends nothing: the code leaves the
 * computer if the user pastes it into something that does.
 */
class AskAssistant {
    constructor(diagnostics) {
        this.diagnostics = diagnostics;
        this.registered = [
            vscode.languages.registerCodeActionsProvider(
                '*', this, { providedCodeActionKinds: [vscode.CodeActionKind.QuickFix] }
            ),
            vscode.commands.registerCommand('redlyne.copyRequest', (...args) => this.copy(...args))
        ];
    }

    provideCodeActions(document, { start, end }, context) {
        const all = this.diagnostics.shown(document);
        const here = all.filter(({ line }) => line > start.line && line <= end.line + 1);
        if (!here.length) return [];
        const offer = (title, ...args) => {
            const action = new vscode.CodeAction(title, vscode.CodeActionKind.QuickFix);
            action.command = { title, command: 'redlyne.copyRequest', arguments: [document.uri, ...args] };
            action.diagnostics = context.diagnostics.filter(({ source }) => source === 'Redlyne');
            return action;
        };
        const offers = [offer('Redlyne: Copy a request for your AI assistant', start.line + 1, end.line + 1)];
        if (all.length > here.length) offers.push(offer(`Redlyne: Copy a request for all ${all.length} problems of this file`));
        return offers;
    }

    /** Copy the request for what is marked from the line `first` to `last` (from 1) of a document. */
    async copy(uri, first = 1, last = Infinity) {
        const document = vscode.workspace.textDocuments.find(other => other.uri.toString() === uri.toString());
        const all = document ? this.diagnostics.shown(document) : [];
        const findings = all.filter(({ line }) => line >= first && line <= last);
        if (!findings.length) {
            vscode.window.showWarningMessage('🔴 [Redlyne]: Nothing is marked there any more');
            return;
        }
        const secrets = all.filter(({ cwe }) => cwe.some(name => SECRETS.includes(nameOf(name)))).map(({ line }) => line);
        await vscode.env.clipboard.writeText(requestFor(document, findings, secrets));
        vscode.window.showInformationMessage('🔴 [Redlyne]: Copied. Paste it into your AI assistant');
    }

    dispose() {
        this.registered.forEach(disposable => disposable.dispose());
    }
}


/** The path of a file in its workspace. Of any other only the name: the folders can have that of the user in them. */
function nameIn(uri) {
    // (of a cell VS Code would give all of the path)
    const name = vscode.workspace.asRelativePath(vscode.Uri.file(uri.fsPath));
    return path.isAbsolute(name) ? path.basename(name) : name;
}


/** What to ask about some findings. The lines with `secrets` are left out of the code. */
function requestFor(document, findings, secrets) {
    const lines = Array.from({ length: document.lineCount }, (_, i) => document.lineAt(i).text);
    const isCell = document.uri.scheme === 'vscode-notebook-cell';
    const name = '`' + nameIn(document.uri) + '`';
    const where = document.isUntitled ? 'this code' : isCell ? `a cell of ${name}` : name;

    const wanted = new Map();  // what must be true afterwards, and for which weaknesses
    const reports = findings.map(({ line, cwe, description, comment }) => {
        const names = cwe.map(nameOf);
        const said = `- Line ${line}${names.length ? `, ${names.join(', ')}` : ''}: ${description}`;
        if (comment && comment !== description) return `${said}\n  Advice: ${comment}`;
        for (const name of names.filter(name => goals[name])) {
            wanted.set(goals[name], new Set(wanted.get(goals[name])).add(name));
        }
        return said;
    });
    const aims = [...wanted].map(([goal, names]) => `- ${[...names].join(', ')}: ${goal}`);

    const pieces = blocksAround(lines, findings.map(({ line }) => line - 1)).map(([first, last]) => {
        const code = lines.slice(first, last + 1).map((text, i) => secrets.includes(first + i + 1)
            ? `${/^\s*/.exec(text)[0]}# (left out by Redlyne: there is a secret on this line)` : text).join('\n');
        // (the code can have such signs in it)
        const fence = '`'.repeat(Math.max(3, ...(code.match(/`+/g) || []).map(({ length }) => length + 1)));
        const from = first === last ? `Line ${first + 1}` : `Lines ${first + 1} to ${last + 1}`;
        return `${from}:\n\n${fence}python\n${code}\n${fence}`;
    });

    return [
        `Redlyne, which looks for security weaknesses with fixed rules, reports this in ${where}:`,
        reports.join('\n'),
        ...(aims.length ? [`What must be true afterwards:\n${aims.join('\n')}`] : []),
        ...pieces,
        'Look at the code first. If a weakness is there, rewrite the code so that it is gone and the program still '
        + 'does what it is for, and tell me what you have changed. If it isn\'t there, leave the code as it is and '
        + 'tell me why. If you can\'t change the file, give me the new code.'
    ].join('\n\n') + '\n';
}


/**
 * The function around each of some rows or, outside of a function, a few rows before
 * and after: the first and the last row, from 0. Those that touch are one.
 */
function blocksAround(lines, rows) {
    const indent = row => /^\s*/.exec(lines[row])[0].length;
    const isBlank = row => lines[row].trim() === '';
    const isOutside = (row, top) => !isBlank(row) && indent(row) <= indent(top) && !/^\s*[)\]}#]/.test(lines[row]);

    const blocks = rows.map(row => {
        let [first, last] = [row - 5, row + 5];
        // (a decorator belongs to the function under it)
        let top = row;
        while (top < lines.length - 1 && /^\s*@/.test(lines[top])) top += 1;
        let inside = Infinity;
        for (; top >= 0; top--) {
            if (isBlank(top) || indent(top) >= inside) continue;
            if (/^\s*(async\s+)?def\s/.test(lines[top])) break;
            if (!/^\s*[)\]}#]/.test(lines[top])) inside = indent(top);
        }
        if (top >= 0) {
            first = top;
            while (first > 0 && /^\s*@/.test(lines[first - 1]) && indent(first - 1) === indent(top)) first -= 1;
            last = Math.max(row, top);
            while (last + 1 < lines.length && !isOutside(last + 1, top)) last += 1;
        }
        if (last - first >= MOST_LINES) {
            first = Math.max(first, row - MOST_LINES / 2);
            last = Math.min(last, row + MOST_LINES / 2);
        }
        [first, last] = [Math.max(first, 0), Math.min(last, lines.length - 1)];
        while (first < row && isBlank(first)) first += 1;
        // (a comment above the next function isn't of this one)
        while (last > row && (isBlank(last) || (top >= 0 && indent(last) <= indent(top) && /^\s*#/.test(lines[last])))) last -= 1;
        return [first, last];
    });

    const merged = [];
    for (const [first, last] of blocks.sort(([a], [b]) => a - b)) {
        const before = merged[merged.length - 1];
        if (before && first <= before[1] + 1) before[1] = Math.max(before[1], last);
        else merged.push([first, last]);
    }
    return merged;
}


module.exports = AskAssistant;
module.exports.blocksAround = blocksAround;
