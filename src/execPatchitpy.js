const { spawn } = require('child_process');
const vscode = require('vscode');
const path = require('path');
const fs = require('fs');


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
    const { spawnSync } = require('child_process');
    const candidates = process.platform === 'win32'
        ? ['python', 'python3', 'py']
        : ['python3', 'python'];
    for (const cmd of candidates) {
        try {
            const res = spawnSync(cmd, ['--version'], { stdio: 'ignore' });
            if (res.status === 0) return cmd;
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
 */
function runEngine(srcFile, lines, folder, cell) {
    const analysis = new Promise((resolve, reject) => {
        const python = findPython();
        if (!python) {
            const msg = 'Python 3 was not found on PATH. Install Python 3.10+ and reload VS Code.';
            vscode.window.showErrorMessage(`🔴 [Redlyne]: ${msg}`);
            return reject(new Error(msg));
        }

        const enginePath = path.join(__dirname, '..', 'launch_tool', 'redlyne.py');
        if (!fs.existsSync(enginePath)) {
            const msg = `Engine not found at ${enginePath}. The extension install looks corrupted.`;
            vscode.window.showErrorMessage(`🔴 [Redlyne]: ${msg}`);
            return reject(new Error(msg));
        }

        const args = [enginePath, '--format', 'engine-result', srcFile];
        if (lines) args.push('--lines', lines.join(':'));
        if (cell) args.push('--cell', cell.join(':'));
        if (folder) args.push('--folder', folder);
        const child = spawn(python, args);
        let stdout = '';
        let stderr = '';
        let isLate = false;
        const timer = setTimeout(() => {
            isLate = true;
            child.kill('SIGKILL');
            // Not when it has ended: what can't be killed would keep the user waiting.
            const err = new Error(`Stopped after ${runEngine.timeLimit} seconds. Try again with fewer lines.`);
            reject(Object.assign(err, { isLate }));
        }, runEngine.timeLimit * 1000);
        child.stdout.on('data', (chunk) => { stdout += chunk.toString(); });
        child.stderr.on('data', (chunk) => { stderr += chunk.toString(); });
        child.on('error', (err) => {
            clearTimeout(timer);
            if (isLate) return;
            vscode.window.showErrorMessage(`🔴 [Redlyne]: Failed to start engine: ${err.message}`);
            reject(err);
        });
        child.on('close', (code) => {
            clearTimeout(timer);
            if (isLate) return;
            if (code !== 0) {
                vscode.window.showErrorMessage(`🔴 [Redlyne]: Engine exited with code ${code}: ${stderr}`);
                return reject(new Error(`engine exit ${code}: ${stderr}`));
            }
            let parsed;
            try {
                parsed = JSON.parse(stdout);
            } catch (e) {
                vscode.window.showErrorMessage(`🔴 [Redlyne]: Could not parse engine output: ${e.message}`);
                return reject(e);
            }
            resolve(parsed);
        });
    });
    // In the status bar, because VS Code shows only the first three of the
    // notifications that come together. Those are for what was found and for
    // the question about the patch, which nobody would see otherwise.
    vscode.window.withProgress(
        { location: vscode.ProgressLocation.Window, title: 'Redlyne is running' },
        () => analysis.catch(() => {})
    );
    return analysis;
}


// A file of 8,000 lines takes less than 10 seconds.
runEngine.timeLimit = 60;


module.exports = runEngine;
