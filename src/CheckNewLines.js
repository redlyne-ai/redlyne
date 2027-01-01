const fs = require('fs');
const vscode = require('vscode');

const { lineAfter } = require('./Diagnostics');
const linesBefore = require('./newLines');
const runEngine = require('./execPatchitpy');


/**
 * Checks by itself the Python files that are saved, and marks what it finds in
 * their new lines. It also follows the programs that write files without VS Code,
 * as coding agents do: VS Code reads such a file again if it is open. If it is not,
 * the file is checked when the user opens it, if Git lists it among the changes.
 *
 * New is what has changed since the last commit or, if Git can't tell, since the
 * file was opened. The engine reads all of it, and of the findings we show
 *   - those on new lines,
 *   - those on other lines that weren't there before the change, such as a
 *     command that gets its text from a new line, and
 *   - those that are marked already, for instance by "Run Analysis".
 * Nothing pops up: who opens or saves a file hasn't asked for anything.
 */
class CheckNewLines {
    constructor(diagnostics) {
        this.diagnostics = diagnostics;
        this.opened = new Map();   // for each document, its text when it was opened
        this.old = new Map();      // for each document, a text and what the engine finds in it
        this.timers = new Map();   // the documents that have been written by others just now
        this.waiting = new Set();  // the documents to check, one after the other
        this.seen = new WeakSet();  // the documents that have been checked because the user opened them
        this.tooLong = new WeakSet();
        vscode.workspace.textDocuments.forEach(document => this.remember(document));
        this.listeners = [
            vscode.window.onDidChangeVisibleTextEditors(() => this.look()),
            vscode.workspace.onDidOpenTextDocument(document => this.remember(document)),
            vscode.workspace.onDidSaveTextDocument(document => this.check(document)),
            vscode.workspace.onDidChangeTextDocument(event => this.follow(event)),
            vscode.workspace.onDidCloseTextDocument(document => this.forget(document))
        ];
        this.followGit().catch(err => console.log('Redlyne: no Git,', err.message));
    }

    /** Look again each time that Git has read a repository: VS Code shows the files before that. */
    async followGit() {
        const extension = vscode.extensions.getExtension('vscode.git');
        if (!extension) {  // it is off until the user trusts the folder
            const wait = vscode.extensions.onDidChange(() => {
                wait.dispose();
                this.followGit().catch(err => console.log('Redlyne: no Git,', err.message));
            });
            this.listeners.push(wait);
            return;
        }
        const git = (await extension.activate()).getAPI(1);
        const follow = repository => this.listeners.push(repository.state.onDidChange(() => this.look()));
        this.listeners.push(git.onDidOpenRepository(follow));
        git.repositories.forEach(follow);
        this.look();
    }

    /** Check the documents that the user sees for the first time, if Git says that they have changed. */
    look() {
        for (const { document } of vscode.window.visibleTextEditors) {
            if (this.seen.has(document) || !isPythonFile(document) || !changeOf(document)) continue;
            if (this.check(document)) this.seen.add(document);
        }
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
        }, CheckNewLines.delay));
    }

    /** Check `document` as soon as the others that wait have been checked. Returns false if it isn't to be checked. */
    check(document) {
        const isWanted = isPythonFile(document) && !this.tooLong.has(document)
            && vscode.workspace.getConfiguration('redlyne', document.uri).get('checkNewLines');
        if (!isWanted) return false;
        this.remember(document);
        this.waiting.add(document);
        if (!this.work) this.work = this.checkAll();
        return true;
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
        const isShown = show(shown => {
            const marked = new Set(shown.map(finding => key(finding.line, finding)));
            return now.filter(finding => finding.isNew || marked.has(key(finding.line, finding)));
        });
        // (the command has marked something in the meantime, or has applied a patch)
        if (!isShown && !document.isClosed) this.waiting.add(document);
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
            vscode.window.setStatusBarMessage('Redlyne: this file is too long, its new lines are not checked', 10000);
        } else if (!this.hasExplained) {
            this.hasExplained = true;
            vscode.window.showWarningMessage(`🔴 [Redlyne]: New lines can't be checked. ${err.message}`);
        }
    }

    dispose() {
        this.timers.forEach(clearTimeout);
        this.waiting.clear();
        this.hasExplained = true;  // (nobody is there to read it)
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
 * The repository of a file, if Git has read it. We ask the extension for Git that
 * comes with VS Code. It doesn't run in a folder that the user doesn't trust, where
 * the settings of a repository could make Git start other programs.
 */
function repositoryOf(uri) {
    const git = vscode.extensions.getExtension('vscode.git');
    const repository = git && git.isActive && git.exports.getAPI(1).getRepository(uri);
    return repository && repository.state.HEAD ? repository : undefined;
}


/** If two paths are the same for VS Code's Git: only on Linux is `App.py` another file than `app.py`. */
function isSamePath(one, other) {
    return one === other || (process.platform !== 'linux' && one.toLowerCase() === other.toLowerCase());
}


/** What Git lists for `document`, if it has changed since the last commit. Not if Git ignores the file. */
function changeOf({ uri }) {
    try {
        const { state } = repositoryOf(uri);
        return [state.indexChanges, state.workingTreeChanges, state.untrackedChanges, state.mergeChanges]
            .flatMap(changes => changes || [])
            .find(change => isSamePath(change.uri.fsPath, uri.fsPath));
    } catch (_) {  // Git is off, or doesn't know the file
        return undefined;
    }
}


/**
 * What the last commit has in place of `document`: nothing if it is a new file,
 * undefined if Git can't tell.
 */
async function textBefore(document) {
    try {
        const repository = repositoryOf(document.uri);
        if (!repository) return undefined;
        if (!repository.state.HEAD.commit) return '';  // there is no commit yet
        const { renameUri, originalUri } = changeOf(document) || {};
        const { fsPath } = renameUri ? originalUri : document.uri;
        // (of a link Git only knows where it goes, not what is there)
        const file = fs.lstatSync(document.uri.fsPath, { throwIfNoEntry: false });
        if (file && file.isSymbolicLink()) return undefined;
        // (only the second of these says if the file isn't there, or if Git has failed)
        return await repository.show('HEAD', fsPath)
            .catch(() => repository.getObjectDetails('HEAD', fsPath).then(() => undefined));
    } catch (err) {
        // A file that the last commit doesn't have is new only if Git lists it. If not,
        // Git ignores it, or it is in a linked folder or in a repository of its own.
        return err.gitErrorCode === 'UnknownPath' && changeOf(document) ? '' : undefined;
    }
}


// How long another program may take between two changes of a file, in milliseconds.
CheckNewLines.delay = 500;


module.exports = CheckNewLines;
