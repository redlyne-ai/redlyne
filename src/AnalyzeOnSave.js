const vscode = require('vscode');

const { lineAfter } = require('./Diagnostics');
const linesBefore = require('./newLines');
const runEngine = require('./execPatchitpy');


/**
 * Checks by itself the Python files that are saved, and marks what it finds in
 * their new lines. It also follows the programs that write files without VS Code,
 * as coding agents do: VS Code reads such a file again if it is open.
 *
 * New is what has changed since the last commit or, if Git can't tell, since the
 * file was opened. The engine reads all of it, and of the findings we show
 *   - those on new lines,
 *   - those on other lines that weren't there before the change, such as a
 *     command that gets its text from a new line, and
 *   - those that are marked already, for instance by "Run Analysis".
 * Nothing pops up: who saves a file hasn't asked for anything.
 */
class AnalyzeOnSave {
    constructor(diagnostics) {
        this.diagnostics = diagnostics;
        this.opened = new Map();   // for each document, its text when it was opened
        this.old = new Map();      // for each document, a text and what the engine finds in it
        this.timers = new Map();   // the documents that have been written by others just now
        this.waiting = new Set();  // the documents to check, one after the other
        this.tooLong = new WeakSet();
        vscode.workspace.textDocuments.forEach(document => this.remember(document));
        this.listeners = [
            vscode.workspace.onDidOpenTextDocument(document => this.remember(document)),
            vscode.workspace.onDidSaveTextDocument(document => this.check(document)),
            vscode.workspace.onDidChangeTextDocument(event => this.follow(event)),
            vscode.workspace.onDidCloseTextDocument(document => this.forget(document))
        ];
    }

    remember(document) {
        if (!isPythonFile(document) || this.opened.has(document)) return;
        // (a new document that gets its name now is opened again, as that file)
        const text = document.getText();
        const isJustNamed = vscode.workspace.textDocuments.some(other => other.isUntitled && other.getText() === text);
        this.opened.set(document, isJustNamed ? '' : text);
    }

    forget(document) {
        clearTimeout(this.timers.get(document));
        [this.opened, this.old, this.timers, this.waiting].forEach(documents => documents.delete(document));
    }

    follow({ document, contentChanges }) {
        if (this.current && document === this.current.document) this.current.changes.push(contentChanges);
        // What changes and is as on the disk all the same has been written there by
        // another program. It may not have finished, and VS Code may not know yet
        // that the document has changes to save.
        if (!contentChanges.length || document.isDirty || !isPythonFile(document)) return;
        clearTimeout(this.timers.get(document));
        this.timers.set(document, setTimeout(() => {
            this.timers.delete(document);
            if (!document.isDirty) this.check(document);
        }, AnalyzeOnSave.delay));
    }

    /** Check `document` as soon as the others that wait have been checked. */
    check(document) {
        const isWanted = isPythonFile(document) && !this.tooLong.has(document)
            && vscode.workspace.getConfiguration('redlyne', document.uri).get('analyzeOnSave');
        if (!isWanted) return;
        this.remember(document);
        this.waiting.add(document);
        if (!this.work) this.work = this.checkAll();
    }

    async checkAll() {
        for (const document of this.waiting) {  // (also those that are added in the meantime)
            this.waiting.delete(document);
            this.current = { document, changes: [] };
            try {
                await this.checkNow(document);
            } catch (err) {
                this.explain(err, document);
            }
        }
        this.current = this.work = null;
    }

    async checkNow(document) {
        const { changes } = this.current;
        const text = document.getText();
        const show = this.diagnostics.update(document);
        const committed = await textBefore(document);
        const before = committed === undefined ? this.opened.get(document) : committed;
        if (before === undefined) return;  // it has been closed
        const origins = linesBefore(before, text);
        const isSame = origins.every((origin, i) => origin === i) && origins.length === before.split(/\r\n|\r|\n/).length;

        let findings = [];
        if (!isSame || this.diagnostics.isShowing(document)) {
            ({ findings } = await runEngine.onText(text, document, undefined, undefined, true));
        }
        const origin = ({ line }) => origins[line - 1];
        let wasThere = new Set();
        if (!isSame && findings.some(finding => origin(finding) !== -1)) wasThere = await this.findingsIn(before, document);
        const isNew = finding => !isSame
            && (origin(finding) === -1 || !wasThere.has(key(origin(finding) + 1, finding)));

        // The document may have changed in the meantime.
        const now = findings.map(finding => ({
            ...finding, isNew: isNew(finding), line: changes.reduce(lineAfter, finding.line)
        }));
        show(shown => {
            const marked = new Set(shown.map(finding => key(finding.line, finding)));
            return now.filter(finding => finding.isNew || marked.has(key(finding.line, finding)));
        });
    }

    /** What the engine finds in the text that `document` had before. */
    async findingsIn(text, document) {
        const known = this.old.get(document);
        if (known && known.text === text) return known.found;
        const { findings } = await runEngine.onText(text, document, undefined, undefined, true);
        const found = new Set(findings.map(finding => key(finding.line, finding)));
        if (!document.isClosed) this.old.set(document, { text, found });
        return found;
    }

    /** Say once why nothing is checked. */
    explain(err, document) {
        console.error('Redlyne:', err);
        if (err.isLate) {
            this.tooLong.add(document);
            vscode.window.setStatusBarMessage('Redlyne: this file is too long to be checked when it is saved', 10000);
        } else if (!this.hasExplained) {
            this.hasExplained = true;
            vscode.window.showWarningMessage(`🔴 [Redlyne]: New lines can't be checked when you save. ${err.message}`);
        }
    }

    dispose() {
        this.timers.forEach(clearTimeout);
        this.waiting.clear();
        this.listeners.forEach(listener => listener.dispose());
    }
}


function isPythonFile({ languageId, uri }) {
    return languageId === 'python' && uri.scheme === 'file';
}


function key(line, { rule_id }) {
    return `${line}:${rule_id}`;
}


/**
 * What the last commit has in place of `document`: nothing if it is a new file,
 * undefined if Git can't tell. We ask the extension for Git that comes with VS Code.
 * It doesn't run in a folder that the user doesn't trust, where the settings of a
 * repository could make Git start other programs.
 */
async function textBefore({ uri }) {
    try {
        const git = vscode.extensions.getExtension('vscode.git');
        const repository = git && git.isActive && git.exports.getAPI(1).getRepository(uri);
        if (!repository || !repository.state.HEAD) return undefined;
        if (!repository.state.HEAD.commit) return '';  // there is no commit yet
        // (only the second of these says if the file isn't there, or if Git has failed)
        return await repository.show('HEAD', uri.fsPath)
            .catch(() => repository.getObjectDetails('HEAD', uri.fsPath).then(() => undefined));
    } catch (err) {
        return err.gitErrorCode === 'UnknownPath' ? '' : undefined;
    }
}


// How long another program may take between two changes of a file, in milliseconds.
AnalyzeOnSave.delay = 500;


module.exports = AnalyzeOnSave;
