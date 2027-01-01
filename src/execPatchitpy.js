const { spawn, spawnSync } = require('child_process');
const vscode = require('vscode');
const os = require('os');
const path = require('path');
const fs = require('fs');


let knownPython;  // (to look for it takes as long as a short analysis)
const engines = new Set();  // those that are running
const copies = new Set();  // the folders with the code that they read


/**
 * Find the Python interpreter to use. Tries `python3` first (POSIX
 * convention), then falls back to `python`. Returns the first one whose
 * --version succeeds, or null if neither is found.
 *
 * Cross-platform note: on macOS / Linux the binary is usually `python3`.
 * On Windows the official installer registers both `python` and the
 * `py` launcher; `python` is the more common shebang there.
 */
function findPython() {
    if (knownPython) return knownPython;
    const candidates = process.platform === 'win32'
        ? ['python', 'python3', 'py']
        : ['python3', 'python'];
    for (const cmd of candidates) {
        try {
            const res = spawnSync(cmd, ['--version'], { stdio: 'ignore' });
            if (res.status === 0) return knownPython = cmd;
        } catch (_) { /* try next */ }
    }
    return null;
}


/**
 * Run the Redlyne Python engine on a single file, or on some of its
 * `lines` ([first, last], 1-based and inclusive), and return the parsed
 * EngineResult JSON. `folder` is where the document is, if `srcFile` is a
 * copy of it. `cell` are the lines of the cell to patch, if it is a notebook.
 *
 * The engine prints one JSON object to stdout when invoked with
 * `--format engine-result`. We capture stdout, parse it, and resolve
 * with the resulting object. Any non-zero exit or parse failure is
 * surfaced as a rejected promise so the caller can inform the user, and so
 * is an engine that hasn't finished within `runEngine.timeLimit` seconds.
 *
 * With `isSilent` nothing of this is said to the user, who hasn't asked for
 * the analysis, and the limit is `runEngine.silentTimeLimit`.
 */
function runEngine(srcFile, lines, folder, cell, isSilent) {
    const timeLimit = isSilent ? runEngine.silentTimeLimit : runEngine.timeLimit;
    const showError = message => { if (!isSilent) vscode.window.showErrorMessage(`🔴 [Redlyne]: ${message}`); };
    const analysis = new Promise((resolve, reject) => {
        const python = findPython();
        if (!python) {
            const msg = 'Python 3 was not found on PATH. Install Python 3.10+ and reload VS Code.';
            showError(msg);
            return reject(new Error(msg));
        }

        const enginePath = path.join(__dirname, '..', 'launch_tool', 'redlyne.py');
        if (!fs.existsSync(enginePath)) {
            const msg = `Engine not found at ${enginePath}. The extension install looks corrupted.`;
            showError(msg);
            return reject(new Error(msg));
        }

        const args = [enginePath, '--format', 'engine-result', srcFile];
        if (lines) args.push('--lines', lines.join(':'));
        if (cell) args.push('--cell', cell.join(':'));
        if (folder) args.push('--folder', folder);
        const child = spawn(python, args);
        engines.add(child);
        let stdout = '';
        let stderr = '';
        let isLate = false;
        const timer = setTimeout(() => {
            isLate = true;
            child.kill('SIGKILL');
            // Not when it has ended: what can't be killed would keep the user waiting.
            const err = new Error(`Stopped after ${timeLimit} seconds. Try again with fewer lines.`);
            reject(Object.assign(err, { isLate }));
        }, timeLimit * 1000);
        child.stdout.on('data', (chunk) => { stdout += chunk.toString(); });
        child.stderr.on('data', (chunk) => { stderr += chunk.toString(); });
        child.on('error', (err) => {
            clearTimeout(timer);
            engines.delete(child);
            if (isLate) return;
            showError(`Failed to start engine: ${err.message}`);
            reject(err);
        });
        child.on('close', (code) => {
            clearTimeout(timer);
            engines.delete(child);
            if (isLate) return;
            if (code !== 0) {
                showError(`Engine exited with code ${code}: ${stderr}`);
                return reject(new Error(`engine exit ${code}: ${stderr}`));
            }
            let parsed;
            try {
                parsed = JSON.parse(stdout);
            } catch (e) {
                showError(`Could not parse engine output: ${e.message}`);
                return reject(e);
            }
            resolve(parsed);
        });
    });
    if (isSilent) return analysis;
    // In the status bar, because VS Code shows only the first three of the
    // notifications that come together. Those are for what was found and for
    // the question about the patch, which nobody would see otherwise.
    vscode.window.withProgress(
        { location: vscode.ProgressLocation.Window, title: 'Redlyne is running' },
        () => analysis.catch(() => {})
    );
    return analysis;
}


/**
 * Run the engine on the `text` of a document, or on some of its lines. It
 * reads a copy in the temp folder of the system, because the document may have
 * changes that aren't saved. The copy is deleted in any case. The other
 * arguments are those of runEngine().
 */
async function runEngineOnText(text, document, lines, cell, isSilent) {
    const filePath = document.uri.fsPath;
    // A document that was never saved has a name, but no folder.
    const folder = path.isAbsolute(filePath) ? path.dirname(filePath) : undefined;
    const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'redlyne-'));
    copies.add(workDir);
    try {
        // Always UTF-8, which is what the engine reads, on any system.
        const copy = path.join(workDir, 'codeFrom_' + path.basename(filePath));
        fs.writeFileSync(copy, text, { encoding: 'utf8' });
        return await runEngine(copy, lines, folder, cell, isSilent);
    } finally {
        remove(workDir);
    }
}


function remove(workDir) {
    copies.delete(workDir);
    // (if it fails, the system empties its temp folder sooner or later)
    try { fs.rmSync(workDir, { recursive: true, force: true }); } catch (_) {}
}


/** Leave nothing behind when VS Code closes: no engine at work and no copy of the code. */
function stopAll() {
    engines.forEach(child => child.kill('SIGKILL'));
    copies.forEach(remove);
}


// A file of 8,000 lines takes less than 10 seconds.
runEngine.timeLimit = 60;
runEngine.silentTimeLimit = 10;


module.exports = runEngine;
module.exports.onText = runEngineOnText;
module.exports.stopAll = stopAll;
