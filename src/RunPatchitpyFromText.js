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
 *   2. Invoke the Python engine on the document (or the notebook it is a cell
 *      of), which returns a parsed EngineResult JSON object.
 *   3. Hand the dict to remediate() which marks the findings in the editor
 *      and drives the user prompts.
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
        diagnostics.replace(document, first + 1, last + 1, []);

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
        const { text, cell } = programOf(document);
        const top = cell ? cell[0] : 1;
        runEngine.onText(text, document, [top + first, top + last], cell)
            .then((result) => {
                remediate(result, document, range, version, diagnostics);
                resolve();
            })
            .catch((err) => {
                // VS Code cuts a notification after some 55 letters.
                const what = err.isLate ? '' : 'Error executing the tool: ';
                vscode.window.showErrorMessage(`🔴 [Redlyne]: ${what}${err.message}`);
                reject(err);
            });
    });
}


module.exports = runPatchitpyFromText;
