const vscode = require('vscode');


/**
 * Drive the user-facing remediation flow given the parsed EngineResult
 * dict produced by `runEngine` (src/execPatchitpy.js).
 *
 * Replaces the legacy bash workflow that wrote intermediate files into
 * a results_codeFrom_<name> directory — we now consume the JSON output
 * directly, which is faster and works on any OS that has Python.
 *
 * `range` holds the lines that were analysed, `version` the version of the
 * document they come from. `diagnostics` marks the findings in the editor, in
 * place of those that were marked on the same lines (src/Diagnostics.js).
 */
function remediate(result, document, range, version, diagnostics) {
    if (!result || result.status === 'safe') {
        vscode.window.showInformationMessage('🔴 [Redlyne]: No vulnerabilities found');
        return;
    }
    if (result.status === 'error') {
        vscode.window.showErrorMessage(`🔴 [Redlyne]: Engine error — ${result.error || 'unknown'}`);
        return;
    }

    // The findings and the patch are for the text that was analysed. On any
    // other text they would be about the wrong lines.
    const hasChanged = () => document.isClosed || document.version !== version;
    if (hasChanged()) {
        vscode.window.showWarningMessage(
            '🔴 [Redlyne]: The file has changed during the analysis — the lines with a problem are not marked. Please run it again.'
        );
    } else {
        diagnostics.replace(document, range.start.line + 1, range.end.line + 1, result.findings || []);
    }

    const vulnList = (result.vulnerabilities || []).join(', ');
    if (vulnList) {
        vscode.window.showInformationMessage(`🔴 [Redlyne]: Detected vulnerabilities of ${vulnList}`);
    }

    // Print every comment the engine produced (one per matched rule).
    const comments = (result.comments || []).filter(Boolean);
    if (comments.length) {
        const bullet = comments.map(c => `• ${c}`).join('\n');
        vscode.window.showInformationMessage(`🔴 [Redlyne]:\n${bullet}`);
    }

    // Not `remediated_code`: its inline encoding can't tell a newline from
    // a literal `\n ` inside a string.
    const edit = result.edit;
    if (!edit) {
        const copy = 'Copy request for AI';
        vscode.window.showInformationMessage(
            '🔴 [Redlyne]: No automatic fix available — see comments above.', ...(hasChanged() ? [] : [copy])
        ).then(choice => {
            if (choice !== copy) return;
            vscode.commands.executeCommand(
                'redlyne.copyRequest', document.uri, range.start.line + 1, range.end.line + 1
            );
        });
        return;
    }

    vscode.window.showInformationMessage(
        '🔴 [Redlyne]: Do you want to fix the code?',
        'Yes',
        'No'
    ).then(choice => {
        if (choice !== 'Yes') {
            vscode.window.showInformationMessage('🔴 [Redlyne]: No change has been applied');
            return;
        }

        if (hasChanged()) {
            vscode.window.showWarningMessage(
                '🔴 [Redlyne]: The file has changed since the analysis — no change has been applied. Please run it again.'
            );
            return;
        }

        // We use a single atomic WorkspaceEdit instead of two chained
        // editor.edit(...) calls. With two edits the second one was
        // dropped silently in some VS Code versions — the buffer got
        // the snippet replaced but the imports never made it in.
        const wsEdit = new vscode.WorkspaceEdit();
        const uri = document.uri;
        if (edit.imports) {
            wsEdit.insert(uri, new vscode.Position(edit.imports_line, 0), edit.imports);
        }
        wsEdit.replace(uri, range, edit.code);

        vscode.workspace.applyEdit(wsEdit).then(applied => {
            if (!applied) {
                vscode.window.showWarningMessage(
                    '🔴 [Redlyne]: VS Code refused to apply the edit.'
                );
                return;
            }
            // What the patch doesn't fix, on the lines where it is now.
            const count = text => text.split(/\r\n|\r|\n/).length;
            const isAbove = edit.imports && edit.imports_line <= range.start.line;
            const first = range.start.line + 1 + (isAbove ? count(edit.imports) - 1 : 0);
            diagnostics.replace(document, first, first + count(edit.code) - 1, result.remaining || []);
            const msg = (result.imports || []).length
                ? '🔴 [Redlyne]: Code modified — imports inserted at the top of the file'
                : '🔴 [Redlyne]: The code has been modified';
            vscode.window.showInformationMessage(msg);
        }, err => {
            vscode.window.showErrorMessage(`🔴 [Redlyne]: applyEdit error — ${err && err.message || err}`);
        });
    });
}


module.exports = remediate;
