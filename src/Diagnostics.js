const vscode = require('vscode');


/**
 * What the last analysis found, where it is: underlined in the editor and
 * listed in the Problems panel, with a link to the page of the CWE.
 *
 * A finding goes away when the next analysis starts, when its document is
 * closed and when its line changes, because only the engine can tell if it
 * still holds. It moves with its line when others are added or removed above.
 */
class Diagnostics {
    constructor() {
        this.collection = vscode.languages.createDiagnosticCollection('redlyne');
        this.last = { document: null, findings: [] };
        this.listeners = [
            vscode.workspace.onDidChangeTextDocument(event => this.follow(event)),
            vscode.workspace.onDidCloseTextDocument(document => {
                if (document === this.last.document) this.start(null);
            })
        ];
    }

    /**
     * Forget the last analysis, because one of `document` starts. Returns the
     * function that shows the findings of the engine (see to_engine_result() in
     * launch_tool/redlyne_engine.py), until yet another analysis starts.
     */
    start(document) {
        const analysis = { document, findings: [] };
        this.last = analysis;
        this.collection.clear();
        return findings => { if (this.last === analysis) this.show(findings); };
    }

    /** Show the findings, except those whose line isn't what the engine has seen. */
    show(findings) {
        const { document } = this.last;
        this.last.findings = findings.filter(({ line, code }) =>
            line > 0 && line <= document.lineCount && document.lineAt(line - 1).text === code);
        this.collection.set(document.uri, this.last.findings.map(toDiagnostic));
    }

    /** Keep up with what is typed. */
    follow({ document, contentChanges }) {
        if (document !== this.last.document) return;
        const { findings } = this.last;
        const moved = findings.map(finding => ({ ...finding, line: lineAfter(finding.line, contentChanges) }));
        // (most of what is typed is on other lines, and moves none of these)
        const isSame = ({ line, code }, i) => line === findings[i].line && document.lineAt(line - 1).text === code;
        if (!moved.every(isSame)) this.show(moved);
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
