import * as vscode from "vscode";
import { ensureApiKey, setApiKey, clearApiKey } from "./aiKey";

export function activate(context: vscode.ExtensionContext) {
  context.subscriptions.push(
    vscode.commands.registerCommand("pyguard.setApiKey", async () => {
      await setApiKey(context);
    })
  );

  context.subscriptions.push(
    vscode.commands.registerCommand("pyguard.clearApiKey", async () => {
      await clearApiKey(context);
    })
  );

  // Yeni sisteme girince key istesin (aiEnabled true ise)
  ensureApiKey(context).catch(() => {});
}

export function deactivate() {}