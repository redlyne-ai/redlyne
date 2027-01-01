const vscode = require('vscode');


/**
 * What the last analysis of each document found, where it is: underlined in the
 * editor and listed in the Problems panel, with a link to the page of the CWE.
 *
 * A finding goes away when the next analysis of its document starts, when that
 * is closed and when its line changes, because only the engine can tell if it
 * still holds. It moves with its line when others are added or removed above.
 */
class Diagnostics {
    constructor() {
        this.collection = vscode.languages.createDiagnosticCollection('redlyne');
        this.last = new Map();  // for each document, its last analysis
        this.listeners = [
            vscode.workspace.onDidChangeTextDocument(event => this.follow(event)),
            vscode.workspace.onDidCloseTextDocument(document => {
                this.last.delete(document);
                this.collection.delete(document.uri);
            })
        ];
    }

    /**
     * Forget the last analysis of `document`, because another one starts. Returns
     * the function that shows the findings of the engine (see to_engine_result() in
     * launch_tool/redlyne_engine.py), until yet another one starts.
     */
    start(document) {
        const analysis = { findings: [] };
        this.last.set(document, analysis);
        this.collection.delete(document.uri);
        return findings => { if (this.last.get(document) === analysis) this.show(document, findings); };
    }

    /**
     * Returns the function that shows other findings than those of the last
     * analysis of `document`, until another one starts. It is given a function
     * that gets the findings shown now, and returns those to show.
     */
    update(document) {
        if (!this.last.has(document)) this.last.set(document, { findings: [] });
        const analysis = this.last.get(document);
        return choose => {
            if (this.last.get(document) === analysis) this.show(document, choose(analysis.findings));
        };
    }

    isShowing(document) {
        return this.last.has(document) && this.last.get(document).findings.length > 0;
    }

    /** Show the findings, except those whose line isn't what the engine has seen. */
    show(document, findings) {
        const analysis = this.last.get(document);
        analysis.findings = findings.filter(({ line, code }) =>
            line > 0 && line <= document.lineCount && document.lineAt(line - 1).text === code);
        // (one mark for a defect that more than one rule reports)
        const isSaid = ({ line, same_as }) => same_as
            && analysis.findings.some(other => other.line === line && other.rule_id === same_as);
        this.collection.set(document.uri, analysis.findings.filter(finding => !isSaid(finding)).map(toDiagnostic));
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
    const problem = `${owasp.join(', ')}: ${description}`;
    const diagnostic = new vscode.Diagnostic(
        new vscode.Range(start, end),
        comment === description ? problem : `${problem}\n${comment}`,
        vscode.DiagnosticSeverity.Warning
    );
    diagnostic.source = 'Redlyne';
    const numbers = cwe.map(name => Number(name.replace('CWE-', '')));
    if (numbers.length) {
        // (there can be only one link)
        diagnostic.code = {
            value: numbers.map(number => `CWE-${number}`).join(', '),
            target: vscode.Uri.parse(`https://cwe.mitre.org/data/definitions/${numbers[0]}.html`)
        };
    }
    return diagnostic;
}


module.exports = Diagnostics;
module.exports.lineAfter = lineAfter;
