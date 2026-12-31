const path = require('path');
const fs = require('fs');
const os = require('os');
const vscode = require('vscode');

const remediate = require('./Remediation');
const runEngine = require('./execPatchitpy');


/**
 * The text of the program that `document` belongs to, and the first and last
 * line (1-based) of the document in it. In a notebook every cell is a
 * document, but the imports, names and seeds it relies on are in other cells.
 * Not so for one that starts with a line like `%%bash` or `%%writefile`: it is
 * text for another program. And what `%%timeit` runs keeps its names to itself.
 */
function programOf(document) {
    const isDocument = other => other.uri.toString() === document.uri.toString();
    const cells = vscode.workspace.notebookDocuments
        .map(notebook => notebook.getCells().map(cell => cell.document))
        .find(documents => documents.some(isDocument));
    const command = other => (/^\s*%%(\w*)/.exec(other.getText()) || [])[1];
    const shared = [undefined, 'time', 'capture', 'prun'];
    if (!cells || ![...shared, 'timeit'].includes(command(document))) return { text: document.getText() };

    const python = cells.filter(other => isDocument(other)
        || (other.languageId === 'python' && shared.includes(command(other))));
    const before = python.slice(0, python.findIndex(isDocument)).reduce((lines, other) => lines + other.lineCount, 0);
    return {
        text: python.map(other => other.getText()).join('\n'),
        cell: [before + 1, before + document.lineCount]
    };
}


/**
 * Run the Redlyne engine on the lines the user has selected.
 *
 * Flow:
 *   1. Work out the selected lines in the active editor.
 *   2. Write the document (or the notebook it is a cell of) to a temp
 *      file under the OS temp dir (avoids issues with read-only mounts and
 *      shared-folder permissions).
 *   3. Invoke the Python engine, which returns a parsed EngineResult
 *      JSON object.
 *   4. Hand the dict to remediate() which shows the findings in the editor
 *      and drives the user prompts.
 *   5. Clean up the temp file regardless of outcome.
 *
 * `diagnostics` has the findings that the editor shows (src/Diagnostics.js).
 */
function runPatchitpyFromText(diagnostics) {
    return new Promise((resolve, reject) => {
        const editor = vscode.window.activeTextEditor;
        if (!editor) {
            return reject(new Error('No active text editor'));
        }

        const document = editor.document;
        const selection = editor.selection;

        if (document.getText(selection).trim() === '') {
            vscode.window.showErrorMessage('🔴 [Redlyne]: No code selected');
            return resolve();
        }

        // Patches can add lines, so the engine works on whole lines. A line
        // doesn't count if only its line break is selected: the first when the
        // selection starts after its text, the last when it stops before it.
        let first = selection.start.line;
        let last = selection.end.line;
        if (last > first && selection.start.character === document.lineAt(first).text.length) first += 1;
        if (last > first && selection.end.character === 0) last -= 1;
        const range = new vscode.Range(new vscode.Position(first, 0), document.lineAt(last).range.end);
        const version = document.version;
        const show = diagnostics.start(document);

        const filePath = document.uri.fsPath;
        const fileName = path.basename(filePath);
        // A document that was never saved has a name, but no folder.
        const folder = path.isAbsolute(filePath) ? path.dirname(filePath) : undefined;
        const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'redlyne-'));
        const tempFilePath = path.join(workDir, 'codeFrom_' + fileName);

        // We send the whole document to the engine VERBATIM: only the
        // selected lines are analysed, but whether a patch is safe can
        // depend on the rest of the file. Two legacy pieces have been
        // removed:
        //   - The `#PatchitPy ADD\n` marker prefix, which was only needed
        //     by the bash pipeline.
        //   - `removePythonComments(...)`, which stripped every `#` and
        //     triple-quoted string before scanning. That made docstrings
        //     and explanatory comments disappear from the patched code
        //     the user got back. The Python engine handles comments
        //     correctly without preprocessing.
        //
        // Always write UTF-8: VS Code gives us text as a JS string
        // (UTF-16 internally) and the Python engine reads with
        // encoding="utf-8". Explicit for cross-platform consistency.
        const { text, cell } = programOf(document);
        fs.writeFileSync(tempFilePath, text, { encoding: 'utf8' });

        const top = cell ? cell[0] : 1;
        runEngine(tempFilePath, [top + first, top + last], folder, cell)
            .then((result) => {
                remediate(result, document, range, version, show);
                resolve();
            })
            .catch((err) => {
                // VS Code cuts a notification after some 55 letters.
                const what = err.isLate ? '' : 'Error executing the tool: ';
                vscode.window.showErrorMessage(`🔴 [Redlyne]: ${what}${err.message}`);
                reject(err);
            })
            .finally(() => {
                // Best-effort cleanup; ignore failures (next reboot will
                // reclaim the OS temp dir anyway).
                try { fs.rmSync(workDir, { recursive: true, force: true }); } catch (_) {}
            });
    });
}


module.exports = runPatchitpyFromText;
