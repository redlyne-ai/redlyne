const vscode = require('vscode');

// What must be true of a line once it is corrected, for each CWE.
const goals = require('../launch_tool/goals.json');


/**
 * What was found in each document, where it is: underlined in the editor and
 * listed in the Problems panel, with a link to the page of the CWE.
 *
 * A finding goes away when its line is analysed again, when the document is
 * closed and when its line changes, because only the engine can tell if it
 * still holds. It moves with its line when others are added or removed above.
 */
class Diagnostics {
    constructor() {
        this.collection = vscode.languages.createDiagnosticCollection('redlyne');
        this.last = new Map();  // for each document, what is marked
        this.listeners = [
            vscode.workspace.onDidChangeTextDocument(event => this.follow(event)),
            vscode.workspace.onDidCloseTextDocument(document => {
                this.last.delete(document);
                this.collection.delete(document.uri);
            })
        ];
    }

    /**
     * Show the findings of the engine (see to_engine_result() in
     * launch_tool/redlyne_engine.py) for the lines from `first` to `last`, in place
     * of those that are marked there.
     */
    replace(document, first, last, findings) {
        const { findings: marked } = this.last.get(document) || { findings: [] };
        const others = marked.filter(({ line }) => line < first || line > last);
        this.last.set(document, {});
        this.show(document, [...others, ...findings].sort((a, b) => a.line - b.line));
    }

    /**
     * Returns the function that shows other findings in all of `document`. It is
     * given a function that gets those shown now, and returns those to show. It does
     * nothing and returns false if replace() has been called in the meantime.
     */
    update(document) {
        if (!this.last.has(document)) this.last.set(document, { findings: [] });
        const now = this.last.get(document);
        return choose => {
            if (this.last.get(document) !== now) return false;
            this.show(document, choose(now.findings));
            return true;
        };
    }

    isShowing(document) {
        return this.last.has(document) && this.last.get(document).findings.length > 0;
    }

    /** What is marked in a document: a defect that more than one rule reports is there once. */
    shown(document) {
        const { findings } = this.last.get(document) || { findings: [] };
        const isSaid = ({ line, same_as }) => same_as
            && findings.some(other => other.line === line && other.rule_id === same_as);
        return findings.filter(finding => !isSaid(finding));
    }

    /** Show the findings, except those whose line isn't what the engine has seen. */
    show(document, findings) {
        const now = this.last.get(document);
        now.findings = findings.filter(({ line, code }) =>
            line > 0 && line <= document.lineCount && document.lineAt(line - 1).text === code);
        this.collection.set(document.uri, this.shown(document).map(toDiagnostic));
    }

    /** Keep up with what is typed. */
    follow({ document, contentChanges }) {
        const { findings } = this.last.get(document) || { findings: [] };
        if (!findings.length) return;
        const moved = findings.map(finding => ({ ...finding, line: lineAfter(finding.line, contentChanges) }));
        // (most of what is typed is on other lines, and moves none of these)
        const isSame = ({ line, code }, i) => line === findings[i].line && document.lineAt(line - 1).text === code;
        if (!moved.every(isSame)) this.show(document, moved);
    }

    dispose() {
        [this.collection, ...this.listeners].forEach(disposable => disposable.dispose());
    }
}


/**
 * The number (from 1) that a line has after some changes of its document, or 0
 * if one of them has replaced it. The positions of all of them (from 0) are
 * those before the changes, as VS Code gives them.
 */
function lineAfter(line, changes) {
    const row = line - 1;
    for (const { range: { start, end }, text } of changes) {
        const isAbove = end.line < row || (end.line === row && end.character === 0);
        if (isAbove) {
            line += text.split(/\r\n|\r|\n/).length - 1 - (end.line - start.line);
        } else if (start.line < row || (start.line === row && start.character === 0 && end.line > row)) {
            return 0;
        }
    }
    return line;
}


function toDiagnostic({ line, code, cwe, owasp, description, comment }) {
    const start = new vscode.Position(line - 1, code.length - code.trimStart().length);
    const end = new vscode.Position(line - 1, code.trimEnd().length);
    const names = cwe.map(nameOf);
    // (also for the assistants that have an entry of their own in the light bulb: they get this text)
    const wanted = [...new Set(names.map(name => goals[name]).filter(Boolean))].join('; ');
    const advice = comment !== description ? comment
        : wanted && `What must be true once it is corrected: ${wanted}`;
    const diagnostic = new vscode.Diagnostic(
        new vscode.Range(start, end),
        [`${owasp.join(', ')}: ${description}`, advice].filter(Boolean).join('\n'),
        vscode.DiagnosticSeverity.Warning
    );
    diagnostic.source = 'Redlyne';
    if (names.length) {
        // (there can be only one link)
        diagnostic.code = {
            value: names.join(', '),
            target: vscode.Uri.parse(`https://cwe.mitre.org/data/definitions/${names[0].replace('CWE-', '')}.html`)
        };
    }
    return diagnostic;
}


/** The usual name of a weakness: CWE-22 for the `CWE-022` of the rules. */
function nameOf(cwe) {
    return `CWE-${Number(cwe.replace('CWE-', ''))}`;
}


module.exports = Diagnostics;
module.exports.goals = goals;
module.exports.lineAfter = lineAfter;
module.exports.nameOf = nameOf;
